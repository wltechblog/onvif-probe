package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/xml"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Command line arguments
var (
	deviceIP   string
	port       int
	username   string
	password   string
	useHTTPS   bool
	skipVerify bool
	verbose    bool
)

// SOAP envelope structure
type Envelope struct {
	XMLName xml.Name `xml:"Envelope"`
	Body    Body     `xml:"Body"`
}

// SOAP body structure
type Body struct {
	XMLName xml.Name `xml:"Body"`
	Content string   `xml:",innerxml"`
}

// GetCapabilities response structures
type GetDeviceInformationResponse struct {
	XMLName         xml.Name `xml:"GetDeviceInformationResponse"`
	Manufacturer    string   `xml:"Manufacturer"`
	Model           string   `xml:"Model"`
	FirmwareVersion string   `xml:"FirmwareVersion"`
	SerialNumber    string   `xml:"SerialNumber"`
	HardwareId      string   `xml:"HardwareId"`
}

type GetCapabilitiesResponse struct {
	XMLName      xml.Name    `xml:"GetCapabilitiesResponse"`
	Capabilities Capabilities `xml:"Capabilities"`
}

type Capabilities struct {
	Analytics  EndpointReference `xml:"Analytics"`
	Device     EndpointReference `xml:"Device"`
	Events     EndpointReference `xml:"Events"`
	Imaging    EndpointReference `xml:"Imaging"`
	Media      EndpointReference `xml:"Media"`
	PTZ        EndpointReference `xml:"PTZ"`
	Extension  Extension         `xml:"Extension"`
}

type Extension struct {
	DeviceIO EndpointReference `xml:"DeviceIO"`
}

type EndpointReference struct {
	XAddr   string `xml:"XAddr"`
	Version struct {
		Major int `xml:"Major"`
		Minor int `xml:"Minor"`
	} `xml:"Version"`
}

// GetServices response structures
type GetServicesResponse struct {
	XMLName  xml.Name  `xml:"GetServicesResponse"`
	Services []Service `xml:"Service"`
}

type Service struct {
	Namespace string `xml:"Namespace"`
	XAddr     string `xml:"XAddr"`
	Version   struct {
		Major int `xml:"Major"`
		Minor int `xml:"Minor"`
	} `xml:"Version"`
}

// Service and method information
type ServiceInfo struct {
	Name     string
	Namespace string
	Endpoint string
	Version  string
	Methods  []string
}

type GetWsdlUrlResponse struct {
	XMLName xml.Name `xml:"GetWsdlUrlResponse"`
	WsdlURL string   `xml:"WsdlUrl"`
}

var serviceDisplayNames = map[string]string{
	"advancedsecurity": "AdvancedSecurity",
	"analytics":        "Analytics",
	"device":           "Device",
	"deviceio":         "DeviceIO",
	"display":          "Display",
	"events":           "Events",
	"imaging":          "Imaging",
	"media":            "Media",
	"network":          "Network",
	"ptz":              "PTZ",
	"receiver":         "Receiver",
	"recording":        "Recording",
	"replay":           "Replay",
	"search":           "Search",
}

var serviceNamespaceWSDLPaths = map[string]string{
	"http://www.onvif.org/ver10/device/wsdl":   "/ver10/device/wsdl/devicemgmt.wsdl",
	"http://www.onvif.org/ver10/events/wsdl":   "/ver10/events/wsdl/event.wsdl",
	"http://www.onvif.org/ver10/media/wsdl":    "/ver10/media/wsdl/media.wsdl",
	"http://www.onvif.org/ver10/deviceio/wsdl": "/ver10/deviceio.wsdl",
	"http://www.onvif.org/ver10/deviceIO/wsdl": "/ver10/deviceio.wsdl",
	"http://www.onvif.org/ver20/imaging/wsdl":  "/ver20/imaging/wsdl/imaging.wsdl",
	"http://www.onvif.org/ver20/ptz/wsdl":      "/ver20/ptz/wsdl/ptz.wsdl",
}

const defaultONVIFWSDLBaseURL = "https://www.onvif.org"

func init() {
	flag.StringVar(&deviceIP, "ip", "", "IP address of the ONVIF device (required)")
	flag.IntVar(&port, "port", 80, "Port of the ONVIF device")
	flag.StringVar(&username, "user", "", "Username for authentication")
	flag.StringVar(&password, "pass", "", "Password for authentication")
	flag.BoolVar(&useHTTPS, "https", false, "Use HTTPS instead of HTTP")
	flag.BoolVar(&skipVerify, "skip-verify", false, "Skip TLS certificate verification")
	flag.BoolVar(&verbose, "verbose", false, "Enable verbose output")
}

func extractServiceName(namespace string) string {
	namespace = strings.TrimSpace(strings.TrimSuffix(namespace, "/"))
	if namespace == "" {
		return "Unknown"
	}

	parts := strings.Split(namespace, "/")
	name := parts[len(parts)-1]
	if strings.EqualFold(name, "wsdl") && len(parts) > 1 {
		name = parts[len(parts)-2]
	}

	if displayName, ok := serviceDisplayNames[strings.ToLower(name)]; ok {
		return displayName
	}

	if name == "" {
		return "Unknown"
	}

	return strings.ToUpper(name[:1]) + name[1:]
}

func main() {
	flag.Parse()

	if deviceIP == "" {
		fmt.Println("Error: IP address is required")
		flag.Usage()
		os.Exit(1)
	}

	// Create HTTP client with appropriate settings
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: skipVerify,
			},
		},
	}

	// Determine protocol
	protocol := "http"
	if useHTTPS {
		protocol = "https"
	}

	// Base URL for the device
	baseURL := fmt.Sprintf("%s://%s:%d/onvif/device_service", protocol, deviceIP, port)

	fmt.Printf("Probing ONVIF device at %s...\n", baseURL)

	// Get device information
	deviceInfo, err := getDeviceInformation(client, baseURL)
	if err != nil {
		fmt.Printf("Error getting device information: %v\n", err)
	} else {
		fmt.Println("\n=== Device Information ===")
		for key, value := range deviceInfo {
			fmt.Printf("%s: %s\n", key, value)
		}
	}

	// Get device capabilities
	capabilities, err := getDeviceCapabilities(client, baseURL)
	if err != nil {
		fmt.Printf("Error getting device capabilities: %v\n", err)
	} else {
		fmt.Println("\n=== Device Capabilities ===")
		for _, capability := range capabilities {
			fmt.Printf("- %s (v%s): %s\n", capability.Name, capability.Version, capability.Endpoint)
		}
	}

	// Get available services
	services, err := getDeviceServices(client, baseURL)
	if err != nil {
		fmt.Printf("Error getting device services: %v\n", err)
	} else {
		fmt.Println("\n=== Device Services ===")
		deviceWSDLBaseURL, wsdlErr := getDeviceWSDLBaseURL(client, baseURL)
		if verbose && wsdlErr != nil {
			fmt.Printf("GetWsdlUrl error: %v\n", wsdlErr)
		}
		for _, service := range services {
			fmt.Printf("\nService: %s (v%s)\n", service.Name, service.Version)
			fmt.Printf("Endpoint: %s\n", service.Endpoint)
			
			// Get service methods
			methods, err := getServiceMethods(client, service, deviceWSDLBaseURL)
			if err != nil {
				fmt.Printf("  Error getting methods: %v\n", err)
			} else {
				fmt.Println("Methods:")
				for _, method := range methods {
					fmt.Printf("  - %s\n", method)
				}
			}
		}
	}
}

func applyRequestAuth(req *http.Request) {
	if username == "" {
		return
	}

	req.SetBasicAuth(username, password)
}

func escapeXMLText(value string) string {
	var buffer bytes.Buffer
	if err := xml.EscapeText(&buffer, []byte(value)); err != nil {
		return value
	}

	return buffer.String()
}

func buildWSSecurityHeader() (string, error) {
	if username == "" {
		return "", nil
	}

	created := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	expires := time.Now().UTC().Add(10 * time.Second).Format("2006-01-02T15:04:05.000Z")

	nonce := make([]byte, 20)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}

	digestInput := make([]byte, 0, len(nonce)+len(created)+len(password))
	digestInput = append(digestInput, nonce...)
	digestInput = append(digestInput, created...)
	digestInput = append(digestInput, password...)
	passwordDigest := sha1.Sum(digestInput)

	return fmt.Sprintf(`<wsse:Security s:mustUnderstand="1" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
	<wsu:Timestamp wsu:Id="Timestamp-1">
	  <wsu:Created>%s</wsu:Created>
	  <wsu:Expires>%s</wsu:Expires>
	</wsu:Timestamp>
	<wsse:UsernameToken wsu:Id="UsernameToken-1">
	  <wsse:Username>%s</wsse:Username>
	  <wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">%s</wsse:Password>
	  <wsse:Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">%s</wsse:Nonce>
	  <wsu:Created>%s</wsu:Created>
	</wsse:UsernameToken>
</wsse:Security>`,
		created,
		expires,
		escapeXMLText(username),
		base64.StdEncoding.EncodeToString(passwordDigest[:]),
		base64.StdEncoding.EncodeToString(nonce),
		created,
	), nil
}

func buildSOAPEnvelope(body string) (string, error) {
	securityHeader, err := buildWSSecurityHeader()
	if err != nil {
		return "", err
	}

	if securityHeader == "" {
		return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
	<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
	  <s:Body>%s</s:Body>
	</s:Envelope>`, body), nil
	}

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
	<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
	  <s:Header>%s</s:Header>
	  <s:Body>%s</s:Body>
	</s:Envelope>`, securityHeader, body), nil
}

// Send SOAP request to the device
func sendSOAPRequest(client *http.Client, url string, soapAction string, body string) ([]byte, error) {
	soapEnvelope, err := buildSOAPEnvelope(body)
	if err != nil {
		return nil, err
	}

	if verbose {
		fmt.Printf("Request URL: %s\n", url)
		fmt.Printf("Request body: %s\n", soapEnvelope)
	}

	req, err := http.NewRequest("POST", url, bytes.NewBufferString(soapEnvelope))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/soap+xml; charset=utf-8")
	if soapAction != "" {
		req.Header.Set("SOAPAction", soapAction)
	}
	applyRequestAuth(req)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	responseBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if verbose {
		fmt.Printf("Response status: %s\n", resp.Status)
		fmt.Printf("Response body: %s\n", string(responseBody))
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP error: %s", resp.Status)
	}

	return responseBody, nil
}

// Get device information
func getDeviceInformation(client *http.Client, url string) (map[string]string, error) {
	requestBody := `<GetDeviceInformation xmlns="http://www.onvif.org/ver10/device/wsdl"/>`
	
	resp, err := sendSOAPRequest(client, url, "", requestBody)
	if err != nil {
		return nil, err
	}

	// Parse XML response
	var envelope Envelope
	if err := xml.Unmarshal(resp, &envelope); err != nil {
		return nil, err
	}

	var deviceInfoResponse GetDeviceInformationResponse
	if err := xml.Unmarshal([]byte(envelope.Body.Content), &deviceInfoResponse); err != nil {
		return nil, err
	}

	// Extract device information
	info := make(map[string]string)

	if deviceInfoResponse.Manufacturer != "" {
		info["Manufacturer"] = deviceInfoResponse.Manufacturer
	}
	if deviceInfoResponse.Model != "" {
		info["Model"] = deviceInfoResponse.Model
	}
	if deviceInfoResponse.FirmwareVersion != "" {
		info["FirmwareVersion"] = deviceInfoResponse.FirmwareVersion
	}
	if deviceInfoResponse.SerialNumber != "" {
		info["SerialNumber"] = deviceInfoResponse.SerialNumber
	}
	if deviceInfoResponse.HardwareId != "" {
		info["HardwareId"] = deviceInfoResponse.HardwareId
	}

	return info, nil
}

// Get device capabilities
func getDeviceCapabilities(client *http.Client, url string) ([]ServiceInfo, error) {
	requestBody := `<GetCapabilities xmlns="http://www.onvif.org/ver10/device/wsdl">
		<Category>All</Category>
	</GetCapabilities>`
	
	resp, err := sendSOAPRequest(client, url, "", requestBody)
	if err != nil {
		return nil, err
	}

	// Parse XML response
	var envelope Envelope
	if err := xml.Unmarshal(resp, &envelope); err != nil {
		return nil, err
	}

	// Unmarshal capabilities
	var capabilitiesResponse GetCapabilitiesResponse
	if err := xml.Unmarshal([]byte(envelope.Body.Content), &capabilitiesResponse); err != nil {
		return nil, err
	}

	// Extract capabilities
	var capabilities []ServiceInfo

	// Analytics
	if capabilitiesResponse.Capabilities.Analytics.XAddr != "" {
		capabilities = append(capabilities, ServiceInfo{
			Name:     "Analytics",
			Endpoint: capabilitiesResponse.Capabilities.Analytics.XAddr,
			Version:  fmt.Sprintf("%d.%d", capabilitiesResponse.Capabilities.Analytics.Version.Major, capabilitiesResponse.Capabilities.Analytics.Version.Minor),
		})
	}

	// Device
	if capabilitiesResponse.Capabilities.Device.XAddr != "" {
		capabilities = append(capabilities, ServiceInfo{
			Name:     "Device",
			Endpoint: capabilitiesResponse.Capabilities.Device.XAddr,
			Version:  fmt.Sprintf("%d.%d", capabilitiesResponse.Capabilities.Device.Version.Major, capabilitiesResponse.Capabilities.Device.Version.Minor),
		})
	}

	// Events
	if capabilitiesResponse.Capabilities.Events.XAddr != "" {
		capabilities = append(capabilities, ServiceInfo{
			Name:     "Events",
			Endpoint: capabilitiesResponse.Capabilities.Events.XAddr,
			Version:  fmt.Sprintf("%d.%d", capabilitiesResponse.Capabilities.Events.Version.Major, capabilitiesResponse.Capabilities.Events.Version.Minor),
		})
	}

	// Imaging
	if capabilitiesResponse.Capabilities.Imaging.XAddr != "" {
		capabilities = append(capabilities, ServiceInfo{
			Name:     "Imaging",
			Endpoint: capabilitiesResponse.Capabilities.Imaging.XAddr,
			Version:  fmt.Sprintf("%d.%d", capabilitiesResponse.Capabilities.Imaging.Version.Major, capabilitiesResponse.Capabilities.Imaging.Version.Minor),
		})
	}

	// Media
	if capabilitiesResponse.Capabilities.Media.XAddr != "" {
		capabilities = append(capabilities, ServiceInfo{
			Name:     "Media",
			Endpoint: capabilitiesResponse.Capabilities.Media.XAddr,
			Version:  fmt.Sprintf("%d.%d", capabilitiesResponse.Capabilities.Media.Version.Major, capabilitiesResponse.Capabilities.Media.Version.Minor),
		})
	}

	// PTZ
	if capabilitiesResponse.Capabilities.PTZ.XAddr != "" {
		capabilities = append(capabilities, ServiceInfo{
			Name:     "PTZ",
			Endpoint: capabilitiesResponse.Capabilities.PTZ.XAddr,
			Version:  fmt.Sprintf("%d.%d", capabilitiesResponse.Capabilities.PTZ.Version.Major, capabilitiesResponse.Capabilities.PTZ.Version.Minor),
		})
	}

	// DeviceIO
	if capabilitiesResponse.Capabilities.Extension.DeviceIO.XAddr != "" {
		capabilities = append(capabilities, ServiceInfo{
			Name:     "DeviceIO",
			Endpoint: capabilitiesResponse.Capabilities.Extension.DeviceIO.XAddr,
			Version:  fmt.Sprintf("%d.%d", capabilitiesResponse.Capabilities.Extension.DeviceIO.Version.Major, capabilitiesResponse.Capabilities.Extension.DeviceIO.Version.Minor),
		})
	}

	return capabilities, nil
}

// Get device services
func getDeviceServices(client *http.Client, url string) ([]ServiceInfo, error) {
	requestBody := `<GetServices xmlns="http://www.onvif.org/ver10/device/wsdl">
		<IncludeCapability>true</IncludeCapability>
	</GetServices>`
	
	resp, err := sendSOAPRequest(client, url, "", requestBody)
	if err != nil {
		return nil, err
	}

	// Parse XML response
	var envelope Envelope
	if err := xml.Unmarshal(resp, &envelope); err != nil {
		return nil, err
	}

	// Unmarshal services
	var servicesResponse GetServicesResponse
	if err := xml.Unmarshal([]byte(envelope.Body.Content), &servicesResponse); err != nil {
		return nil, err
	}

	// Extract services
	var services []ServiceInfo
	for _, service := range servicesResponse.Services {
		services = append(services, ServiceInfo{
			Name:      extractServiceName(service.Namespace),
			Namespace: service.Namespace,
			Endpoint:  service.XAddr,
			Version:   fmt.Sprintf("%d.%d", service.Version.Major, service.Version.Minor),
		})
	}

	return services, nil
}


func getDeviceWSDLBaseURL(client *http.Client, deviceServiceURL string) (string, error) {
	requestBody := `<GetWsdlUrl xmlns="http://www.onvif.org/ver10/device/wsdl"/>`

	resp, err := sendSOAPRequest(client, deviceServiceURL, "", requestBody)
	if err != nil {
		return "", err
	}

	var envelope Envelope
	if err := xml.Unmarshal(resp, &envelope); err != nil {
		return "", err
	}

	var wsdlResponse GetWsdlUrlResponse
	if err := xml.Unmarshal([]byte(envelope.Body.Content), &wsdlResponse); err != nil {
		return "", err
	}

	baseURL := normalizeWSDLBaseURL(wsdlResponse.WsdlURL)
	if verbose && baseURL != "" {
		fmt.Printf("GetWsdlUrl response: %s\n", baseURL)
	}

	return baseURL, nil
}

// Get service methods by parsing WSDL
func getServiceMethods(client *http.Client, service ServiceInfo, deviceWSDLBaseURL string) ([]string, error) {
	localWSDLURL := service.Endpoint
	if !strings.Contains(localWSDLURL, "?wsdl") {
		localWSDLURL += "?wsdl"
	}

	methods, message, err := fetchWSDLMethods(client, localWSDLURL, true)
	if err != nil {
		return nil, err
	}
	if len(methods) > 0 {
		return methods, nil
	}

	standardWSDLURL := resolveServiceWSDLURL(deviceWSDLBaseURL, service.Namespace)
	if standardWSDLURL != "" {
		fallbackMethods, fallbackMessage, err := fetchWSDLMethods(client, standardWSDLURL, false)
		if err != nil {
			return nil, err
		}
		if len(fallbackMethods) > 0 {
			return fallbackMethods, nil
		}
		if fallbackMessage != "" {
			message = fallbackMessage
		}
	}

	if message != "" {
		return []string{message}, nil
	}

	return []string{"[No methods found]"}, nil
}

func fetchWSDLMethods(client *http.Client, wsdlURL string, includeAuth bool) ([]string, string, error) {
	if verbose {
		fmt.Printf("WSDL URL: %s\n", wsdlURL)
	}

	req, err := http.NewRequest("GET", wsdlURL, nil)
	if err != nil {
		return nil, "", err
	}
	if includeAuth {
		applyRequestAuth(req)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()

	wsdlContent, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, "", err
	}

	if verbose {
		fmt.Printf("WSDL response status: %s\n", resp.Status)
		fmt.Printf("WSDL response body: %s\n", string(wsdlContent))
	}

	if resp.StatusCode != http.StatusOK {
		return nil, "[WSDL not available]", nil
	}

	if message := describeWSDLFetchFailure(string(wsdlContent)); message != "" {
		return nil, message, nil
	}

	// Parse WSDL to extract operations
	methods := extractOperationsFromWSDL(string(wsdlContent))
	if len(methods) == 0 {
		return nil, "[No methods found]", nil
	}

	return methods, "", nil
}

func normalizeWSDLBaseURL(wsdlURL string) string {
	wsdlURL = strings.TrimSpace(strings.TrimSuffix(wsdlURL, "/"))
	if wsdlURL == "" {
		return ""
	}
	if !strings.Contains(wsdlURL, "://") {
		wsdlURL = "https://" + wsdlURL
	}
	return wsdlURL
}

func resolveServiceWSDLURL(deviceWSDLBaseURL string, namespace string) string {
	path, ok := serviceNamespaceWSDLPaths[namespace]
	if !ok {
		return ""
	}

	baseURL := normalizeWSDLBaseURL(deviceWSDLBaseURL)
	if baseURL == "" {
		baseURL = defaultONVIFWSDLBaseURL
	}

	return strings.TrimSuffix(baseURL, "/") + path
}

// Extract operations from WSDL content
func extractOperationsFromWSDL(wsdlContent string) []string {
	var methods []string

	decoder := xml.NewDecoder(strings.NewReader(wsdlContent))
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}

		startElement, ok := token.(xml.StartElement)
		if !ok || startElement.Name.Local != "operation" {
			continue
		}

		for _, attr := range startElement.Attr {
			if attr.Name.Local == "name" && attr.Value != "" && !contains(methods, attr.Value) {
				methods = append(methods, attr.Value)
				break
			}
		}
	}
	
	return methods
}

func describeWSDLFetchFailure(wsdlContent string) string {
	trimmed := strings.TrimSpace(strings.ToLower(wsdlContent))
	if trimmed == "" {
		return "[Empty WSDL response]"
	}

	if strings.HasPrefix(trimmed, "<html") || strings.Contains(trimmed, "<html") {
		if strings.Contains(trimmed, "http method not supported") {
			return "[Device does not expose WSDL over HTTP GET]"
		}
		return "[Device returned HTML instead of WSDL]"
	}

	return ""
}

// Check if a slice contains a string
func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}