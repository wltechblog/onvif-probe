package main

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

type soapEnvelopeForTest struct {
	Header struct {
		Security struct {
			Timestamp struct {
				Created string `xml:"Created"`
				Expires string `xml:"Expires"`
			} `xml:"Timestamp"`
			UsernameToken struct {
				Username string `xml:"Username"`
				Password struct {
					Type  string `xml:"Type,attr"`
					Value string `xml:",chardata"`
				} `xml:"Password"`
				Nonce struct {
					EncodingType string `xml:"EncodingType,attr"`
					Value        string `xml:",chardata"`
				} `xml:"Nonce"`
				Created string `xml:"Created"`
			} `xml:"UsernameToken"`
		} `xml:"Security"`
	} `xml:"Header"`
}

func withCredentials(user, pass string, fn func()) {
	originalUser, originalPass := username, password
	username, password = user, pass
	defer func() {
		username, password = originalUser, originalPass
	}()
	fn()
}

func TestSendSOAPRequestUsesBasicAuthAndWSSecurity(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "admin" || pass != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		requestBody, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("ReadAll() error = %v", err)
		}

		var envelope soapEnvelopeForTest
		if err := xml.Unmarshal(requestBody, &envelope); err != nil {
			t.Fatalf("xml.Unmarshal() error = %v", err)
		}

		security := envelope.Header.Security
		if security.UsernameToken.Username != "admin" {
			t.Fatalf("username = %q, want admin", security.UsernameToken.Username)
		}
		if security.Timestamp.Created == "" || security.Timestamp.Expires == "" {
			t.Fatalf("timestamp not populated: %+v", security.Timestamp)
		}

		nonce, err := base64.StdEncoding.DecodeString(security.UsernameToken.Nonce.Value)
		if err != nil {
			t.Fatalf("DecodeString() error = %v", err)
		}

		digestInput := make([]byte, 0, len(nonce)+len(security.UsernameToken.Created)+len("secret"))
		digestInput = append(digestInput, nonce...)
		digestInput = append(digestInput, security.UsernameToken.Created...)
		digestInput = append(digestInput, "secret"...)
		expectedDigest := sha1.Sum(digestInput)
		if got, want := security.UsernameToken.Password.Value, base64.StdEncoding.EncodeToString(expectedDigest[:]); got != want {
			t.Fatalf("password digest = %q, want %q", got, want)
		}

		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `<Envelope><Body><ok/></Body></Envelope>`)
	}))
	defer server.Close()

	withCredentials("admin", "secret", func() {
		if _, err := sendSOAPRequest(server.Client(), server.URL, "", `<Ping/>`); err != nil {
			t.Fatalf("sendSOAPRequest() error = %v", err)
		}
	})
}

func TestGetDeviceWSDLBaseURLParsesSOAPResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
	<s:Body>
		<tds:GetWsdlUrlResponse xmlns:tds="http://www.onvif.org/ver10/device/wsdl">
			<tds:WsdlUrl>www.onvif.org</tds:WsdlUrl>
		</tds:GetWsdlUrlResponse>
	</s:Body>
</s:Envelope>`)
	}))
	defer server.Close()

	wsdlBaseURL, err := getDeviceWSDLBaseURL(server.Client(), server.URL)
	if err != nil {
		t.Fatalf("getDeviceWSDLBaseURL() error = %v", err)
	}
	if wsdlBaseURL != "https://www.onvif.org" {
		t.Fatalf("getDeviceWSDLBaseURL() = %q, want https://www.onvif.org", wsdlBaseURL)
	}
}

func TestGetServiceMethodsUsesLocalWSDLWhenAvailable(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "admin" || pass != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.RawQuery != "wsdl" {
			t.Fatalf("expected ?wsdl query, got %q", r.URL.RawQuery)
		}

		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `<wsdl:definitions><wsdl:operation name="GetProfiles"/></wsdl:definitions>`)
	}))
	defer server.Close()

	withCredentials("admin", "secret", func() {
		methods, err := getServiceMethods(server.Client(), ServiceInfo{Endpoint: server.URL, Namespace: "http://www.onvif.org/ver10/media/wsdl"}, "")
		if err != nil {
			t.Fatalf("getServiceMethods() error = %v", err)
		}
		if len(methods) != 1 || methods[0] != "GetProfiles" {
			t.Fatalf("getServiceMethods() = %v, want [GetProfiles]", methods)
		}
	})
}

func TestGetServiceMethodsFallsBackToStandardWSDLWithoutSendingDeviceAuth(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/service" && r.URL.RawQuery == "wsdl":
			user, pass, ok := r.BasicAuth()
			if !ok || user != "admin" || pass != "secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `<html><head><title>Error</title></head><body>HTTP method not supported</body></html>`)
		case r.URL.Path == "/ver10/media/wsdl/media.wsdl":
			if auth := r.Header.Get("Authorization"); auth != "" {
				t.Fatalf("unexpected Authorization header on fallback WSDL fetch: %q", auth)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `<wsdl:definitions><wsdl:operation name="GetProfiles"/><wsdl:operation name="GetSnapshotUri"/></wsdl:definitions>`)
		default:
			t.Fatalf("unexpected request path: %s?%s", r.URL.Path, r.URL.RawQuery)
		}
	}))
	defer server.Close()

	withCredentials("admin", "secret", func() {
		methods, err := getServiceMethods(server.Client(), ServiceInfo{Endpoint: server.URL + "/service", Namespace: "http://www.onvif.org/ver10/media/wsdl"}, server.URL)
		if err != nil {
			t.Fatalf("getServiceMethods() error = %v", err)
		}
		if len(methods) != 2 || !contains(methods, "GetProfiles") || !contains(methods, "GetSnapshotUri") {
			t.Fatalf("getServiceMethods() = %v", methods)
		}
	})
}

func TestExtractOperationsFromWSDLHandlesNamespacedOperations(t *testing.T) {
	wsdl := `<?xml version="1.0"?>
<w:definitions xmlns:w="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/">
	<w:portType name="Media">
		<w:operation name="GetProfiles"></w:operation>
		<w:operation
			name="GetSnapshotUri"></w:operation>
	</w:portType>
	<w:binding name="MediaBinding">
		<w:operation name="GetProfiles"><soap:operation soapAction="urn:x"/></w:operation>
	</w:binding>
</w:definitions>`

	methods := extractOperationsFromWSDL(wsdl)
	if len(methods) != 2 || !contains(methods, "GetProfiles") || !contains(methods, "GetSnapshotUri") {
		t.Fatalf("extractOperationsFromWSDL() = %v", methods)
	}
}

func TestDescribeWSDLFetchFailure(t *testing.T) {
	if got := describeWSDLFetchFailure(`<html><body>HTTP method not supported</body></html>`); got != "[Device does not expose WSDL over HTTP GET]" {
		t.Fatalf("describeWSDLFetchFailure() = %q", got)
	}
	if got := describeWSDLFetchFailure(`<html><body>oops</body></html>`); got != "[Device returned HTML instead of WSDL]" {
		t.Fatalf("describeWSDLFetchFailure() = %q", got)
	}
	if got := describeWSDLFetchFailure(``); got != "[Empty WSDL response]" {
		t.Fatalf("describeWSDLFetchFailure() = %q", got)
	}
}

func TestResolveServiceWSDLURL(t *testing.T) {
	if got := resolveServiceWSDLURL("www.onvif.org", "http://www.onvif.org/ver10/device/wsdl"); got != "https://www.onvif.org/ver10/device/wsdl/devicemgmt.wsdl" {
		t.Fatalf("resolveServiceWSDLURL() = %q", got)
	}
	if got := resolveServiceWSDLURL("", "http://www.onvif.org/ver10/deviceIO/wsdl"); got != "https://www.onvif.org/ver10/deviceio.wsdl" {
		t.Fatalf("resolveServiceWSDLURL() = %q", got)
	}
}

func TestExtractServiceName(t *testing.T) {
	tests := map[string]string{
		"http://www.onvif.org/ver10/device/wsdl":   "Device",
		"http://www.onvif.org/ver10/events/wsdl":   "Events",
		"http://www.onvif.org/ver20/ptz/wsdl":      "PTZ",
		"http://www.onvif.org/ver10/deviceIO/wsdl": "DeviceIO",
		"http://www.onvif.org/ver20/imaging/wsdl":  "Imaging",
	}

	for namespace, want := range tests {
		if got := extractServiceName(namespace); got != want {
			t.Fatalf("extractServiceName(%q) = %q, want %q", namespace, got, want)
		}
	}
}

func TestGetDeviceInformationParsesNamespacedResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
	<s:Body>
		<tds:GetDeviceInformationResponse xmlns:tds="http://www.onvif.org/ver10/device/wsdl">
			<tds:Manufacturer>DemoCam</tds:Manufacturer>
			<tds:Model>Model X</tds:Model>
			<tds:FirmwareVersion>1.2.3</tds:FirmwareVersion>
			<tds:SerialNumber>ABC123</tds:SerialNumber>
			<tds:HardwareId>HW-42</tds:HardwareId>
		</tds:GetDeviceInformationResponse>
	</s:Body>
</s:Envelope>`)
	}))
	defer server.Close()

	withCredentials("", "", func() {
		info, err := getDeviceInformation(server.Client(), server.URL)
		if err != nil {
			t.Fatalf("getDeviceInformation() error = %v", err)
		}

		if info["Manufacturer"] != "DemoCam" || info["Model"] != "Model X" || info["FirmwareVersion"] != "1.2.3" || info["SerialNumber"] != "ABC123" || info["HardwareId"] != "HW-42" {
			t.Fatalf("getDeviceInformation() = %v", info)
		}
	})
}