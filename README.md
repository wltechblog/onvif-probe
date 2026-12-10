# ONVIF Device Probe Tool

A command-line tool for probing ONVIF-compatible devices and listing their available functions and capabilities.

## Features

- Retrieve basic device information (manufacturer, model, firmware version, etc.)
- Discover device capabilities and supported services
- List available methods for each service
- Support for HTTP and HTTPS connections
- Authentication support (HTTP Basic and WS-Security UsernameToken for SOAP requests)
- Verbose mode for debugging

## Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/onvif-probe.git
cd onvif-probe

# Build the binary
go build -o onvif-probe

# Optionally, move to a directory in your PATH
sudo mv onvif-probe /usr/local/bin/
```

## Usage

Basic usage:

```bash
./onvif-probe -ip 192.168.1.100
```

With authentication:

```bash
./onvif-probe -ip 192.168.1.100 -user admin -pass password
```

Full options:

```bash
./onvif-probe -ip 192.168.1.100 -port 8080 -user admin -pass password -https -skip-verify -verbose
```

### Command-Line Options

| Option | Description | Default |
|--------|-------------|---------|
| `-ip` | IP address of the ONVIF device (required) | - |
| `-port` | Port of the ONVIF device | 80 |
| `-user` | Username for authentication | - |
| `-pass` | Password for authentication | - |
| `-https` | Use HTTPS instead of HTTP | false |
| `-skip-verify` | Skip TLS certificate verification | false |
| `-verbose` | Enable verbose output | false |

## Output Example

```
Probing ONVIF device at http://192.168.1.100:80/onvif/device_service...

=== Device Information ===
Manufacturer: Hikvision
Model: DS-2CD2032-I
FirmwareVersion: V5.5.0
SerialNumber: DS-2CD2032-I20170616AAWRC98765432
HardwareId: 88888888

=== Device Capabilities ===
- Device (v1.10): http://192.168.1.100:80/onvif/device_service
- Media (v2.20): http://192.168.1.100:80/onvif/Media
- Events (v2.0): http://192.168.1.100:80/onvif/Events
- PTZ (v1.1): http://192.168.1.100:80/onvif/PTZ
- Imaging (v2.0): http://192.168.1.100:80/onvif/Imaging

=== Device Services ===

Service: device (v1.10)
Endpoint: http://192.168.1.100:80/onvif/device_service
Methods:
  - GetDeviceInformation
  - GetCapabilities
  - GetServices
  - GetServiceCapabilities
  - GetSystemDateAndTime
  - SetSystemDateAndTime
  - GetScopes
  - SetScopes
  - AddScopes
  - RemoveScopes

Service: media (v2.20)
Endpoint: http://192.168.1.100:80/onvif/Media
Methods:
  - GetProfiles
  - GetStreamUri
  - GetSnapshotUri
  - GetVideoEncoderConfigurations
  - GetOSDs
  - CreateOSD
  - DeleteOSD
```

## Troubleshooting

If you're having trouble connecting to your device:

1. Verify the IP address and port are correct
2. Ensure your credentials are correct if the device requires authentication
3. Try using the `-verbose` flag to see the SOAP requests and responses
4. Some devices might require HTTPS, try adding the `-https` flag
5. If using HTTPS with a self-signed certificate, add the `-skip-verify` flag

## Limitations

- The tool uses a simplified WSDL parsing method to extract operations, which might not work with all ONVIF devices
- HTTP Digest authentication is not currently supported
- The tool may not be able to extract all methods from devices with non-standard WSDL formats

## License

This project is licensed under the MIT License - see the LICENSE file for details.