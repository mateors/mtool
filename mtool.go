package mtool

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/LumenResearch/uasurfer"
	"github.com/mateors/money"
	uuid "github.com/satori/go.uuid"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

var (
	reStringToMap = regexp.MustCompile(`([a-zA-Z_]*):(.*)`)
	reIPv6Addr    = regexp.MustCompile(`^\[(.*)\]:(\d+)$`)

	ipHeaders = [...]string{
		"X-Client-IP",
		"X-Forwarded-For",
		"CF-Connecting-IP",
		"Fastly-Client-Ip",
		"True-Client-Ip",
		"X-Real-Ip",
		"X-Cluster-Client-IP",
		"X-Forwarded",
	}

	regexCacheMu sync.RWMutex
	regexCache   = make(map[string]*regexp.Regexp, 32)
)

const maxRegexCacheSize = 1024

func getRegex(pattern string) *regexp.Regexp {
	regexCacheMu.RLock()
	re, ok := regexCache[pattern]
	regexCacheMu.RUnlock()
	if ok {
		return re
	}

	re = regexp.MustCompile(pattern)

	regexCacheMu.Lock()
	if len(regexCache) < maxRegexCacheSize {
		regexCache[pattern] = re
	}
	regexCacheMu.Unlock()
	return re
}

func toFloat64(v interface{}) float64 {
	switch val := v.(type) {
	case float64:
		return val
	case float32:
		return float64(val)
	case int:
		return float64(val)
	case int64:
		return float64(val)
	case int32:
		return float64(val)
	case uint:
		return float64(val)
	case uint64:
		return float64(val)
	case string:
		f, _ := strconv.ParseFloat(val, 64)
		return f
	default:
		f, _ := strconv.ParseFloat(fmt.Sprintf("%v", v), 64)
		return f
	}
}

// ToString take one argument of any dataType and convert into string
func ToString(data interface{}) string {
	switch v := data.(type) {
	case string:
		return v
	case int:
		return strconv.Itoa(v)
	case int64:
		return strconv.FormatInt(v, 10)
	case int32:
		return strconv.FormatInt(int64(v), 10)
	case uint:
		return strconv.FormatUint(uint64(v), 10)
	case uint64:
		return strconv.FormatUint(v, 10)
	case bool:
		return strconv.FormatBool(v)
	default:
		return fmt.Sprintf("%v", data)
	}
}

// TimeNow current system time mysql datetime format
// 2006-01-02 15:04:05 = 4digitYear-2digitMonth-2digitDate 24HourFormatHour:minute:second
func TimeNow() string {
	return time.Now().Format("2006-01-02 15:04:05")
}

// TimeNowFormatted "2006-01-02 15:04:05"
// Any format you wish as an output
func TimeNowFormatted(timeFormat string) string {
	return time.Now().Format(timeFormat)
}

// GetVarType any variable to its underlysing data type
func GetVarType(myvar interface{}) string {
	if myvar == nil {
		return reflect.Invalid.String()
	}
	return reflect.TypeOf(myvar).Kind().String()
}

// GetStructName get struct to its name
func GetStructName(myvar interface{}) string {
	if myvar == nil {
		return ""
	}
	t := reflect.TypeOf(myvar)
	if t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	return t.Name()
}

// MapToCleanFieldSlice ...
func MapToCleanFieldSlice(sfMap map[string]string) []string {
	fields := make([]string, 0, len(sfMap))
	for k := range sfMap {
		field, _, _ := strings.Cut(k, ",")
		fields = append(fields, field)
	}
	return fields
}

// StructToFieldsType get struct to its field_name and data type
func StructToFieldsType(structRef interface{}) map[string]string {
	typ := reflect.TypeOf(structRef).Elem()
	n := typ.NumField()
	oMap := make(map[string]string, n)
	for i := 0; i < n; i++ {
		f := typ.Field(i)
		tag := f.Tag.Get("json")
		if _, isExist := oMap[tag]; !isExist {
			oMap[tag] = f.Type.Kind().String()
		}
	}
	return oMap
}

// StructToFields structToFields
func StructToFields(structRef interface{}) []string {
	typ := reflect.TypeOf(structRef).Elem()
	n := typ.NumField()
	cols := make([]string, 0, n)
	for i := 0; i < n; i++ {
		cols = append(cols, typ.Field(i).Tag.Get("json"))
	}
	return cols
}

// HashCompare compare plaintext password with hash text
func HashCompare(password, hashpassword string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hashpassword), []byte(password))
	return err == nil
}

// HashBcrypt Generate string to hash
func HashBcrypt(password string) (hash string) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), 14)
	if err != nil {
		return err.Error()
	}
	return string(bytes)
}

func EncodeStr(text, password string) (hexcode string) {
	defer func() {
		if r := recover(); r != nil {
			hexcode = ""
		}
	}()

	if text == "" || password == "" {
		return ""
	}

	ciphertext, err := encrypt([]byte(text), password)
	if err != nil || len(ciphertext) == 0 {
		return ""
	}
	return hex.EncodeToString(ciphertext)
}

func DecodeStr(hexcode, password string) (plaintext string) {
	defer func() {
		if r := recover(); r != nil {
			plaintext = ""
		}
	}()

	if hexcode == "" || password == "" {
		return ""
	}

	data, err := hex.DecodeString(hexcode)
	if err != nil || len(data) == 0 {
		return ""
	}

	byteStr, err := decrypt(data, password)
	if err != nil {
		return ""
	}
	return string(byteStr)
}

func createHashBytes(key string) [32]byte {
	sum := md5.Sum([]byte(key))
	var hexKey [32]byte
	hex.Encode(hexKey[:], sum[:])
	return hexKey
}

func encrypt(data []byte, passphrase string) ([]byte, error) {
	key := createHashBytes(passphrase)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	buf := make([]byte, nonceSize, nonceSize+len(data)+gcm.Overhead())
	if _, err = io.ReadFull(rand.Reader, buf); err != nil {
		return nil, err
	}
	return gcm.Seal(buf, buf, data, nil), nil
}

func decrypt(data []byte, passphrase string) ([]byte, error) {
	key := createHashBytes(passphrase)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}
	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

// ValueType ...
func ValueType(v interface{}) string {
	return reflect.ValueOf(v).Kind().String()
}

// GetMapValue safer way to get value from map
func GetMapValue(mapData map[string]string, key string) (val string) {
	return mapData[key]
}

// GetMapValueI safer way to get value from map
func GetMapValueI(mapData map[string]interface{}, key string) (val string) {
	if v, isOk := mapData[key]; isOk {
		if s, ok := v.(string); ok {
			val = s
		}
	}
	return
}

// StringToMap comma separated string to map
// input=access_name:student,cid:1,login_id:2
// output=map[access_name:student cid:1 login_id:2]
func StringToMap(output string) map[string]string {
	if output == "" {
		return map[string]string{}
	}
	sMap := make(map[string]string, strings.Count(output, ",")+1)
	rest := output
	for {
		var val string
		var hasMore bool
		val, rest, hasMore = strings.Cut(rest, ",")
		if slc := reStringToMap.FindStringSubmatch(val); len(slc) == 3 {
			sMap[slc[1]] = slc[2]
		}
		if !hasMore {
			break
		}
	}
	return sMap
}

// MapToString map to string comma separated
// input=map[access_name:student cid:1 login_id:2]
// output=access_name:student,cid:1,login_id:2
func MapToString(sRow map[string]string) string {
	if len(sRow) == 0 {
		return ""
	}
	var b strings.Builder
	for key, val := range sRow {
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(key)
		b.WriteByte(':')
		b.WriteString(val)
	}
	return b.String()
}

func ReadUserIP(r *http.Request) string {
	// 1. Check proxy headers in priority order
	for _, h := range ipHeaders {
		headerVal := r.Header.Get(h)
		if headerVal == "" {
			continue
		}

		// Headers like X-Forwarded-For can contain multiple IPs: "client, proxy1, proxy2"
		// The leftmost IP is the original client IP
		for _, part := range strings.Split(headerVal, ",") {
			if validIP := cleanAndValidateIP(part); validIP != "" {
				return validIP
			}
		}
	}

	// 2. Fallback to RemoteAddr (always contains "IP:port" in net/http)
	if validIP := cleanAndValidateIP(r.RemoteAddr); validIP != "" {
		return validIP
	}

	log.Println("IP Detect using ReadUserIP:: NO IP FOUND", r.Referer())
	return ""
}

// cleanAndValidateIP strips whitespace, removes ports (handling IPv6 brackets), and validates the IP.
func cleanAndValidateIP(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}

	// Strip port if present (e.g., "192.0.2.1:54321" or "[2001:db8::1]:54321")
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}

	// ParseIP handles both IPv4 and IPv6 and returns nil if invalid
	parsed := net.ParseIP(raw)
	if parsed == nil {
		return ""
	}

	return parsed.String()
}

// StartEndDate takes two argument, both are string, dateTime="", layout := "2006-01-02 03:04:05"
func StartEndDate(dateTime, layout string) (startDate, endDate string) {
	var dtime time.Time
	if dateTime == "" {
		dtime = time.Now()
	} else {
		dtime, _ = time.Parse(layout, dateTime)
	}
	bom := dtime.AddDate(0, 0, -dtime.Day()+1)
	eom := dtime.AddDate(0, 1, -dtime.Day())
	startDate = bom.Format(layout)
	endDate = eom.Format(layout)
	return
}

// GenerateVisitorSession using uuid
func GenerateVisitorSession() string {
	return strings.ToUpper(uuid.NewV1().String())
}

func formatCommas(num int) string {
	str := strconv.Itoa(num)
	re := getRegex(`(d+)(d{3})`)
	for n := ""; n != str; {
		n = str
		str = re.ReplaceAllString(str, "$1,$2")
	}
	return str
}

// CleanText takes any string containing any character and return Alphanumeric
func CleanText(example string) string {
	for i := 0; i < len(example); i++ {
		c := example[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ' ') {
			var b strings.Builder
			b.Grow(len(example))
			b.WriteString(example[:i])
			for j := i + 1; j < len(example); j++ {
				ch := example[j]
				if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == ' ' {
					b.WriteByte(ch)
				}
			}
			return b.String()
		}
	}
	return example
}

// SQLNullString for sql null char
func SQLNullString(s interface{}) sql.NullString {
	d := ToString(s)
	if len(d) == 0 {
		return sql.NullString{}
	}
	return sql.NullString{
		String: d,
		Valid:  true,
	}
}

// BrowserInfo2 parse useragent to map
func BrowserInfo2(userAgent string) map[string]string {
	ua := uasurfer.Parse(userAgent)
	return map[string]string{
		"device":          ua.DeviceType.StringTrimPrefix(),
		"browser_version": fmt.Sprintf("%s %d.%d.%d", ua.Browser.Name.StringTrimPrefix(), ua.Browser.Version.Major, ua.Browser.Version.Minor, ua.Browser.Version.Patch),
		"os_version":      fmt.Sprintf("%s %d", ua.OS.Name.StringTrimPrefix(), ua.OS.Version.Major),
		"platform":        ua.OS.Platform.StringTrimPrefix(),
	}
}

// BrowserInfo parse useragent to map
func BrowserInfo(userAgent, battery string) map[string]string {
	ua := uasurfer.Parse(userAgent)
	device := ua.DeviceType.StringTrimPrefix()

	if battery == "true" {
		device = "Laptop"
	} else if battery == "false" && device == "Computer" {
		device = "Desktop"
	}

	return map[string]string{
		"device":          device,
		"browser_version": fmt.Sprintf("%s %d.%d.%d", ua.Browser.Name.StringTrimPrefix(), ua.Browser.Version.Major, ua.Browser.Version.Minor, ua.Browser.Version.Patch),
		"os_version":      fmt.Sprintf("%s %d", ua.OS.Name.StringTrimPrefix(), ua.OS.Version.Major),
		"platform":        ua.OS.Platform.StringTrimPrefix(),
	}
}

// CheckFileOrFolderExist takes one argument
func CheckFileOrFolderExist(dirName string) bool {
	_, err := os.Stat(dirName)
	return !os.IsNotExist(err)
}

// RegExFindMatch find pattern in data string
func RegExFindMatch(pattern, data string) (match []string) {
	return getRegex(pattern).FindStringSubmatch(data)
}

// IPAddress [::1] to fresh ip
func IPAddress(RemoteAddr string) (ipaddress string) {
	matchA := reIPv6Addr.FindStringSubmatch(RemoteAddr)
	if len(matchA) == 3 {
		ipaddress = matchA[1]
	}
	return
}

// TimeStampToDate formatted date
func TimeStampToDate(timeStamp string) (dateFormated string) {
	i, err := strconv.ParseInt(timeStamp, 10, 64)
	if err != nil {
		fmt.Println("ERROR", err.Error())
		return
	}
	return time.Unix(i, 0).Format("2006-01-02 15:04:05")
}

// ArrayValueExist Make sure a value exist in_array or not
func ArrayValueExist(array []string, value string) bool {
	return ReturnIndexByValue(array, value) != -1
}

// ArrayFind Find a value in_array with its index number
func ArrayFind(array []string, value string) (bool, int) {
	indx := ReturnIndexByValue(array, value)
	if indx == -1 {
		return false, -1
	}
	return true, indx
}

// ArrayDiff Input two string array and get the difference value array
func ArrayDiff(a, b []string) []string {
	temp := make(map[string]int, len(a))
	for _, s := range a {
		temp[s]++
	}
	for _, s := range b {
		temp[s]--
	}

	var result []string
	for s, v := range temp {
		if v != 0 {
			result = append(result, s)
		}
	}
	return result
}

// ArrayDuplicate Get the duplicate value array from two different array
func ArrayDuplicate(a, b []string) []string {
	temp := make(map[string]int, len(a))
	for _, s := range a {
		temp[s]++
	}
	for _, s := range b {
		temp[s]--
	}

	var result []string
	for s, v := range temp {
		if v == 0 {
			result = append(result, s)
		}
	}
	return result
}

// FuncMap Custom function repository used in template
var FuncMap = template.FuncMap{
	"minus":             Mminus,
	"mFormat":           Mformat,
	"toFloat64":         MtoFloat64,
	"toString":          MtoString,
	"toWords":           AmountInWords,
	"plus":              Plus,
	"getFieldValue":     GetFieldValue,
	"sign":              GetSign,
	"fdate":             FormateDate,
	"famount":           AmountFromDebitCredit,
	"getTextMenus":      GetTextMenus,
	"getImageMenus":     GetImageMenus,
	"getMatchedRow":     GetMatchedRow,
	"getLinkRow":        GetLinkRow,
	"getLinkRowByField": GetLinkRowByField,
	"moneyFormat":       MoneyFormat,
	"detailsParser":     LinkDetailsParser,
	"subTotal":          SubTotal,
	"replaceSpace":      ReplaceSpaceBy,
	"toSlice":           StringToSlice,
	"parseDimension":    ParseDimension,
	"uPlus":             Uplus,
	"wishList":          WishList,
	"divideBy":          DivideBy,
}

// WishList check if product_id exist in whishlist
func WishList(productID string, wisthList []map[string]interface{}) bool {
	for _, row := range wisthList {
		if pid, ok := row["product_id"].(string); ok && pid == productID {
			return true
		}
	}
	return false
}

// ParseDimension for samsung/FDL company mobile handset only
func ParseDimension(text, separator string) map[string]string {
	dimension := make(map[string]string, 3)
	w, rest, ok := strings.Cut(text, separator)
	dimension["width"] = w
	if ok {
		h, rest2, ok2 := strings.Cut(rest, separator)
		dimension["height"] = h
		if ok2 {
			t, _, _ := strings.Cut(rest2, separator)
			dimension["thickness"] = t
		}
	}
	return dimension
}

// StringToSlice create a slice using separator
func StringToSlice(text, separator string) (slice []string) {
	return strings.Split(text, separator)
}

// ReplaceSpaceBy remove space by any given char
func ReplaceSpaceBy(productName, replaceby string) (formattedName string) {
	return strings.ReplaceAll(productName, " ", "-")
}

// SubTotal calculate total of a map
func SubTotal(data []map[string]interface{}) float64 {
	var total float64
	for _, row := range data {
		if s, ok := row["payable_amount"].(string); ok {
			payableAmount, _ := strconv.ParseFloat(s, 64)
			total += payableAmount
		}
	}
	return total
}

func getParams(regEx, rawURL string) (paramsMap map[string]string) {
	compRegEx := getRegex(regEx)
	match := compRegEx.FindStringSubmatch(rawURL)
	names := compRegEx.SubexpNames()
	paramsMap = make(map[string]string, len(names))
	for i, name := range names {
		if i > 0 && i <= len(match) {
			paramsMap[name] = match[i]
		}
	}
	return
}

// LinkDetailsParser link string to map
func LinkDetailsParser(data string) map[string]string {
	match := make(map[string]string, strings.Count(data, ",")+1)
	rest := data
	for {
		var item string
		var hasMore bool
		item, rest, hasMore = strings.Cut(rest, ",")
		if key, val, ok := strings.Cut(item, ":"); ok {
			if idx := strings.IndexByte(val, ':'); idx >= 0 {
				val = val[:idx]
			}
			if _, keyExist := match[key]; !keyExist {
				match[key] = val
			}
		}
		if !hasMore {
			break
		}
	}
	return match
}

// MoneyFormat format any number to money format, comma separated
func MoneyFormat(amount interface{}) string {
	fmoney := money.CommaSeparatedMoneyFormat(amount)
	return strings.TrimRight(strings.TrimRight(fmoney, "0"), ".")
}

// GetLinkRowByField for template page
func GetLinkRowByField(tableRows []map[string]interface{}, fieldName, menuID string) (sRow []map[string]interface{}) {
	for _, rMap := range tableRows {
		fieldVal, ok1 := rMap[fieldName].(string)
		linkID, ok2 := rMap["link_id"].(string)
		if ok1 && ok2 && fieldVal == menuID && len(linkID) > 0 {
			sRow = append(sRow, rMap)
		}
	}
	return sRow
}

// GetLinkRow getMatchedRow for go template
func GetLinkRow(tableRows []map[string]interface{}, imenuID string) (sRow []map[string]interface{}) {
	for _, rMap := range tableRows {
		menuID, ok1 := rMap["menu_id"].(string)
		linkID, ok2 := rMap["link_id"].(string)
		if ok1 && ok2 && menuID == imenuID && len(linkID) > 0 {
			sRow = append(sRow, rMap)
		}
	}
	return sRow
}

// GetMatchedRow for golang html template
func GetMatchedRow(tableRows []map[string]interface{}, fieldName, matchValue string) (sRow []map[string]interface{}) {
	for _, rMap := range tableRows {
		if fvalue, ok := rMap[fieldName].(string); ok && fvalue == matchValue {
			sRow = append(sRow, rMap)
		}
	}
	return sRow
}

// GetImageMenus for link create purpose
func GetImageMenus(tableRows []map[string]interface{}, menuID string) map[string]interface{} {
	data := make(map[string]interface{})
	for _, rMap := range tableRows {
		fvalue, ok1 := rMap["parent"].(string)
		image, ok2 := rMap["image"].(string)
		if ok1 && ok2 && fvalue == menuID && image != "" {
			if linkURL, ok3 := rMap["link_url"].(string); ok3 {
				if _, ok := data[linkURL]; !ok {
					data[linkURL] = image
				}
			}
		}
	}
	return data
}

// GetTextMenus for text link
func GetTextMenus(tableRows []map[string]interface{}, menuID string) map[string]interface{} {
	data := make(map[string]interface{})
	for _, rMap := range tableRows {
		fvalue, ok1 := rMap["parent"].(string)
		image, ok2 := rMap["image"].(string)
		if ok1 && ok2 && fvalue == menuID && image == "" {
			if menuName, ok3 := rMap["menu_name"].(string); ok3 {
				if _, ok := data[menuName]; !ok {
					data[menuName] = rMap["menu_id"]
				}
			}
		}
	}
	return data
}

// AmountFromDebitCredit to get which one has value not 0
func AmountFromDebitCredit(debit, credit interface{}) (famount string) {
	sdebit := ToString(debit)
	scredit := ToString(credit)

	if sdebit == "" {
		famount = scredit
	} else if scredit == "" {
		famount = sdebit
	}
	return
}

// FormateDate date formatter
func FormateDate(date string) (fdate string) {
	return DateTimeParser(date, "2006-01-02", "02/01/06")
}

// GetSign Get a sign looking at voucher_name, used in transaction
func GetSign(voucherName string) (sign string) {
	switch voucherName {
	case "Balance Add", "Add", "Add Balance":
		return "+"
	case "Balance Transfer", "Transfer":
		return "-"
	default:
		return ""
	}
}

// GetFieldValue to get any field value
func GetFieldValue(tableRows []map[string]interface{}, fieldName, findMyName string) (sRow map[string]interface{}) {
	for _, rMap := range tableRows {
		if fvalue, ok := rMap[fieldName].(string); ok && fvalue == findMyName {
			return rMap
		}
	}
	return nil
}

// Plus to Add two input in golang html template
func Plus(a, b interface{}) float64 {
	return toFloat64(a) + toFloat64(b)
}

// DivideBy to division on golang html template
func DivideBy(a, b interface{}) float64 {
	return toFloat64(a) / toFloat64(b)
}

// Uplus to add multiple values
func Uplus(nums ...interface{}) string {
	total := 0
	for _, num := range nums {
		switch v := num.(type) {
		case int:
			total += v
		case int64:
			total += int(v)
		case int32:
			total += int(v)
		case string:
			n, _ := strconv.Atoi(v)
			total += n
		default:
			n, _ := strconv.Atoi(fmt.Sprintf("%v", num))
			total += n
		}
	}
	return strconv.Itoa(total)
}

func ToTitle(str string) string {
	return cases.Title(language.English).String(str)
}

// AmountInWords any type amount to string type conversion
func AmountInWords(amount interface{}) (inwords string) {
	return ToTitle(ConvertAnd(int(toFloat64(amount))))
}

// MtoString Custom function for template,
// Takes one input of any formate and convert it to string
func MtoString(a interface{}) string {
	return ToString(a)
}

// Mminus Custom function for template,
// Takes two input and return result after subtraction
func Mminus(a, b interface{}) float64 {
	return toFloat64(a) - toFloat64(b)
}

// Mformat Custom function for template.
// Takes an input (Any type including int,float64,string)
// Return two decimal digit after the point/precision
func Mformat(a interface{}) string {
	return fmt.Sprintf("%.2f", toFloat64(a))
}

// MtoFloat64 Custom function for template.
// Takes an input (Any type including int,float64,string)
// Convert it to float64 and return
func MtoFloat64(a interface{}) float64 {
	return toFloat64(a)
}

// RequestURLtoPage r.RequestURI to path and query string
func RequestURLtoPage(requestURI string) (pageName, query string) {
	purl, _ := url.Parse(requestURI)
	path := strings.TrimLeft(purl.Path, "/")
	pageName = strings.ReplaceAll(path, "/", "_")
	query = purl.RawQuery
	return
}

// PaddingLeft ..
func PaddingLeft(seed interface{}, padStr string, length int) (retStr string) {
	paddingString := ToString(seed)
	if length >= 0 && len(padStr) > 0 {
		if len(paddingString) >= length {
			return paddingString[len(paddingString)-length:]
		}
		if len(padStr) == 1 {
			return strings.Repeat(padStr, length-len(paddingString)) + paddingString
		}
	}
	padCountInt := 1 + ((length - len(padStr)) / len(padStr))
	retStr = strings.Repeat(padStr, padCountInt) + paddingString
	return retStr[(len(retStr) - length):]
}

// PaddingRight ...
func PaddingRight(seed interface{}, padStr string, length int) (retStr string) {
	paddingString := ToString(seed)
	if length >= 0 && len(padStr) > 0 {
		if len(paddingString) >= length {
			return paddingString[:length]
		}
		if len(padStr) == 1 {
			return paddingString + strings.Repeat(padStr, length-len(paddingString))
		}
	}
	padCountInt := 1 + ((length - len(padStr)) / len(padStr))
	retStr = paddingString + strings.Repeat(padStr, padCountInt)
	return retStr[:length]
}

// GenerateBlockNumber unique hexa code
func GenerateBlockNumber() (blockNumber string) {
	v1 := uuid.NewV1()
	var buf [12]byte
	hex.Encode(buf[:], []byte(v1.String()[:6]))
	return strings.ToUpper(string(buf[:]))
}

// GenerateLedgerNumber for accounting voucher
func GenerateLedgerNumber(prefix, suffix string) (ledgerNumber string) {
	return fmt.Sprintf("%v%08s", prefix, suffix)
}

// GenerateDocNumber to Generate random unique document number
func GenerateDocNumber(prefix string) (docNumber string) {
	v1 := uuid.NewV1()
	return prefix + strings.ToUpper(v1.String()[:8])
}

// DateTimeParser datetime parser according to your format
func DateTimeParser(inputDateTime, inputFormat, outputFormat string) (datetime string) {
	ptime, _ := time.Parse(inputFormat, inputDateTime)
	return ptime.Format(outputFormat)
}

// Sum input as many number as wish, get all number summation ex: 10.50,20.03,50.25
// or slice ending with three dots[slice...]-> tool.Sum(aSlice...)
func Sum(nums ...float64) (total float64) {
	for _, num := range nums {
		total += num
	}
	return
}

// ReturnIndexByValue to Get index number by its value from a slice
func ReturnIndexByValue(s []string, val string) (index int) {
	for index, v := range s {
		if v == val {
			return index
		}
	}
	return -1
}

// RemoveFromSliceByValue Remove an item from a slice
func RemoveFromSliceByValue(s []string, value string) []string {
	index := ReturnIndexByValue(s, value)
	if index == -1 {
		return s
	}
	return RemoveFromSlice(s, index)
}

// RemoveFromSlice Remove an item from a slice
func RemoveFromSlice(s []string, i int) []string {
	return append(s[:i], s[i+1:]...)
}

// ErrorInSlice to detect error in a string
func ErrorInSlice(slice []string, val string) (int, bool) {
	for i, item := range slice {
		if strings.Contains(item, val) {
			return i, true
		}
	}
	return -1, false
}

func StringInSlice(slice []string, val string) (int, bool) {
	for i, item := range slice {
		if item == val {
			return i, true
		}
	}
	return -1, false
}

// Call advance func used in
func Call(m map[string]interface{}, name string, params ...interface{}) (result []reflect.Value, err error) {
	f := reflect.ValueOf(m[name])
	if len(params) != f.Type().NumIn() {
		err = errors.New("the number of params is not adapted")
		return
	}
	in := make([]reflect.Value, len(params))
	for k, param := range params {
		in[k] = reflect.ValueOf(param)
	}
	result = f.Call(in)
	return
}

// how many digit's groups to process
const groupsNumber int = 4

var _smallNumbers = []string{
	"zero", "one", "two", "three", "four",
	"five", "six", "seven", "eight", "nine",
	"ten", "eleven", "twelve", "thirteen", "fourteen",
	"fifteen", "sixteen", "seventeen", "eighteen", "nineteen",
}
var _tens = []string{
	"", "", "twenty", "thirty", "forty", "fifty",
	"sixty", "seventy", "eighty", "ninety",
}
var _scaleNumbers = []string{
	"", "thousand", "million", "billion",
}

type digitGroup int

// Convert converts number into the words representation.
func Convert(number int) string {
	return convert(number, false)
}

// ConvertAnd converts number into the words representation
// with " and " added between number groups.
func ConvertAnd(number int) string {
	return convert(number, true)
}

func convert(number int, useAnd bool) string {
	if number == 0 {
		return _smallNumbers[0]
	}

	var groups [groupsNumber]digitGroup
	positive := number
	if positive < 0 {
		positive = -positive
	}

	for i := 0; i < groupsNumber; i++ {
		groups[i] = digitGroup(positive % 1000)
		positive /= 1000
	}

	var textGroup [groupsNumber]string
	for i := 0; i < groupsNumber; i++ {
		textGroup[i] = digitGroup2Text(groups[i], useAnd)
	}

	combined := textGroup[0]
	and := useAnd && (groups[0] > 0 && groups[0] < 100)

	for i := 1; i < groupsNumber; i++ {
		if groups[i] != 0 {
			prefix := textGroup[i] + " " + _scaleNumbers[i]
			if len(combined) != 0 {
				prefix += separator(and)
			}
			and = false
			combined = prefix + combined
		}
	}
	if number < 0 {
		combined = "minus " + combined
	}
	return combined
}

func digitGroup2Text(group digitGroup, useAnd bool) string {
	if group == 0 {
		return ""
	}
	hundreds := group / 100
	tensUnits := int(group % 100)

	var b strings.Builder
	if hundreds != 0 {
		b.WriteString(_smallNumbers[hundreds])
		b.WriteString(" hundred")
		if tensUnits != 0 {
			b.WriteString(separator(useAnd))
		}
	}

	tens := tensUnits / 10
	units := tensUnits % 10

	if tens >= 2 {
		b.WriteString(_tens[tens])
		if units != 0 {
			b.WriteByte('-')
			b.WriteString(_smallNumbers[units])
		}
	} else if tensUnits != 0 {
		b.WriteString(_smallNumbers[tensUnits])
	}
	return b.String()
}

// separator returns proper separator string between number groups.
func separator(useAnd bool) string {
	if useAnd {
		return " and "
	}
	return " "
}

func DateInBetween(dateFormat, compareDate, startDate, endDate string) bool {
	comp, err := time.Parse(dateFormat, compareDate)
	if err != nil {
		return false
	}

	start, err := time.Parse(dateFormat, startDate)
	if err != nil {
		return false
	}

	end, err := time.Parse(dateFormat, endDate)
	if err != nil {
		return false
	}

	return !comp.Before(start) && !comp.After(end)
}

func DayCountBetweenTwoDates(startDate, endDate string) int {
	a, _ := time.Parse("2006-01-02", startDate)
	b, _ := time.Parse("2006-01-02", endDate)

	if a.After(b) {
		a, b = b, a
	}
	if b.Year()-a.Year() < 290 {
		return int(b.Sub(a) / (24 * time.Hour))
	}
	dayCount := -a.YearDay()
	for year := a.Year(); year < b.Year(); year++ {
		dayCount += time.Date(year, time.December, 31, 0, 0, 0, 0, time.UTC).YearDay()
	}
	dayCount += b.YearDay()
	return dayCount
}

// Generics implementation, golang version 1.18 required
func SliceValueExist[T comparable](s []T, v T) bool {
	for _, val := range s {
		if v == val {
			return true
		}
	}
	return false
}
