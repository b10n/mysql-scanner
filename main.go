package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

// Give the server five seconds to open the connection
const connectionTimeout = 5 * time.Second

// The key information extracted from the Server Greeting packet
type Handshake struct {
	ProtocolVersion uint8
	ServerVersion   string
	ConnectionID    uint32
	Capabilities    uint32
	Charset         uint8
	StatusFlags     uint16
	Salt            []byte
	AuthPluginName  string
}

// The final structured data for JSON output
type ScanResult struct {
	HostPort           string   `json:"host_port"`
	Success            bool     `json:"success"`
	ServerVersion      string   `json:"server_version"`
	ProtocolVersion    uint8    `json:"protocol_version"`
	ConnectionID       uint32   `json:"connection_id"`
	RawCapabilityFlags string   `json:"raw_capability_flags"`
	CharsetID          uint8    `json:"charset_id"`
	RawStatusFlags     string   `json:"raw_status_flags"`
	ServerStatus       []string `json:"server_status"`
	SaltHex            string   `json:"salt_hex"`
	AuthPluginName     string   `json:"auth_plugin_name"`
	Capabilities       []string `json:"capabilities"`
}

// Return a slice of strings containing the names of the detected server status/capabilities flags.
func getFlagNames[T ~uint16 | ~uint32](flags T, namesMap map[T]string) []string {
	names := []string{}
	for flag, name := range namesMap {
		if flags&flag != 0 {
			names = append(names, name)
		}
	}
	return names
}

// Read the 4-byte header to determine the packet length,
// then read the rest of the packet body.
func readPacket(conn net.Conn) ([]byte, error) {
	// MySQL packet header size: 4 bytes (3 bytes length + 1 byte sequence ID)
	headerLength := 4
	header := make([]byte, headerLength)
	// Read the 4-byte header (3 bytes length + 1 byte sequence ID)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, fmt.Errorf("failed to read packet header: %w", err)
	}

	// The first 3 bytes are the payload length (Little Endian)
	bodyLength := uint32(header[0]) | uint32(header[1])<<8 | uint32(header[2])<<16

	if bodyLength == 0 {
		return nil, nil // Empty packet
	}

	// Read the packet body
	body := make([]byte, bodyLength)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, fmt.Errorf("failed to read packet body of length %d: %w", bodyLength, err)
	}

	return body, nil
}

// Parse the relevant fields from a raw Server Greeting packet.
func parseHandshake(data []byte) (*Handshake, error) {
	// Minimum required length for all fixed fields.
	// This everything up to and including authPlugDataLen.
	// Strings must at least be one NULL long (checked).
	if len(data) < 23 {
		return nil, fmt.Errorf("packet too short, length: %d", len(data))
	}

	h := &Handshake{}
	cursor := 0

	// Protocol Version (1 byte)
	h.ProtocolVersion = data[cursor]
	cursor++

	// Server Version (NULL-terminated string)
	versionEnd := 0
	for i := cursor; i < len(data); i++ {
		if data[i] == 0x00 {
			versionEnd = i
			break
		}
	}
	if versionEnd == 0 {
		return nil, fmt.Errorf("server version string is not NULL-terminated")
	}
	h.ServerVersion = string(data[cursor:versionEnd])
	cursor = versionEnd + 1 // Skip NULL terminator

	// Connection ID (4 bytes, Little Endian)
	h.ConnectionID = binary.LittleEndian.Uint32(data[cursor : cursor+4])
	cursor += 4

	// Auth Plugin Data Part 1 (8 bytes of scramble data, first half of salt)
	saltPart1 := data[cursor : cursor+8]
	cursor += 8

	// Ignore filler NULL byte
	cursor++

	// Capability Flags (Lower 2 bytes)
	capLower := binary.LittleEndian.Uint16(data[cursor : cursor+2])
	cursor += 2

	//  Default Collation (1 byte)
	h.Charset = data[cursor]
	cursor++

	// Server Status (2 bytes)
	h.StatusFlags = binary.LittleEndian.Uint16(data[cursor : cursor+2])
	cursor += 2

	// Capability Flags (Upper 2 bytes)
	capUpper := binary.LittleEndian.Uint16(data[cursor : cursor+2])
	cursor += 2

	// Combine the two 16-bit chunks into the full 32-bit capability flags
	h.Capabilities = uint32(capUpper)<<16 | uint32(capLower)

	// Check for CLIENT_PROTOCOL_41, which dictates the structure of the rest of the packet
	if h.Capabilities&CLIENT_PROTOCOL_41 == 0 {
		// For pre-4.1, the salt is just the 8 bytes from Part 1, followed by a NULL terminator
		h.Salt = append(saltPart1, 0x00)
		h.AuthPluginName = "mysql_old_password"
		return h, nil
	}

	// Auth Plugin Data Length (1 byte, length of salt data including trailing NULL)
	authPluginDataLen := data[cursor]
	cursor++

	// Reserved (10 bytes)
	cursor += 10

	// We read 8 bytes (saltPart1) previously.
	// The remaining length is (Auth Plugin Data Length) - 8 (including NULL)
	saltPart2Length := int(authPluginDataLen) - 8

	// Safety check: ensure we don't read beyond the packet data
	if saltPart2Length < 0 {
		saltPart2Length = 0
	}
	if cursor+saltPart2Length > len(data) {
		saltPart2Length = len(data) - cursor // Use whatever is left in the packet
	}

	// Auth Plugin Data Part 2 (rest of the salt including the final NULL)
	saltPart2 := data[cursor : cursor+saltPart2Length]
	cursor += saltPart2Length

	// Reconstruct the full salt
	h.Salt = append(saltPart1, saltPart2...)

	// Auth Plugin Name (NULL-terminated string, only if CLIENT_PLUGIN_AUTH is set)
	if h.Capabilities&CLIENT_PLUGIN_AUTH != 0 && cursor < len(data) {
		authPluginEnd := 0
		for i := cursor; i < len(data); i++ {
			if data[i] == 0x00 {
				authPluginEnd = i
				break
			}
		}
		if authPluginEnd > 0 {
			h.AuthPluginName = string(data[cursor:authPluginEnd])
		} else {
			// If CLIENT_PLUGIN_AUTH is set but the NULL-terminated string is malformed or missing
			h.AuthPluginName = "(malformed)"
		}
	} else if h.Capabilities&CLIENT_PLUGIN_AUTH == 0 {
		h.AuthPluginName = "mysql_native_password"
	} else {
		// Should not happen if data is correctly structured
		h.AuthPluginName = "(malformed)"
	}

	return h, nil
}

// Perform the network connection and parse the handshake, returning the result struct.
func scanMySQL(hostPort string) (*ScanResult, error) {
	conn, err := net.DialTimeout("tcp", hostPort, connectionTimeout)
	if err != nil {
		// If connection fails, return a failure result object
		return &ScanResult{HostPort: hostPort, Success: false}, fmt.Errorf("connection failed: %w", err)
	}

	// Close the connection even if readPacket or parseHandshake fails
	defer func() {
		if cErr := conn.Close(); cErr != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed to close connection to %s: %v\n", hostPort, cErr)
		}
	}()

	err = conn.SetReadDeadline(time.Now().Add(connectionTimeout))
	if err != nil {
		return &ScanResult{HostPort: hostPort, Success: false}, fmt.Errorf("failed to set read deadline: %w", err)
	}

	handshakePacket, err := readPacket(conn)
	if err != nil {
		// Connection succeeded, but read failed
		return &ScanResult{HostPort: hostPort, Success: false}, fmt.Errorf("failed to read handshake packet: %w", err)
	}

	handshake, err := parseHandshake(handshakePacket)
	if err != nil {
		// Connection and read succeeded, but parse failed
		return &ScanResult{HostPort: hostPort, Success: false}, fmt.Errorf("failed to parse handshake packet: %w", err)
	}

	// Scan succeeded, construct result from handshake
	result := &ScanResult{
		HostPort:           hostPort,
		Success:            true,
		ServerVersion:      handshake.ServerVersion,
		ProtocolVersion:    handshake.ProtocolVersion,
		ConnectionID:       handshake.ConnectionID,
		RawCapabilityFlags: fmt.Sprintf("0x%X", handshake.Capabilities),
		CharsetID:          handshake.Charset,
		RawStatusFlags:     fmt.Sprintf("0x%X", handshake.StatusFlags),
		ServerStatus:       getFlagNames(handshake.StatusFlags, serverStatusNames),
		SaltHex:            fmt.Sprintf("%X", handshake.Salt),
		AuthPluginName:     handshake.AuthPluginName,
		Capabilities:       getFlagNames(handshake.Capabilities, capabilityNames),
	}

	return result, nil
}

func main() {
	// Define command-line flags with default values
	hostPtr := flag.String("host", "127.0.0.1", "The target MySQL host address.")
	portPtr := flag.String("port", "3306", "The target MySQL port.")

	// Parse the flags
	flag.Parse()

	// Construct the host:port string
	hostPort := fmt.Sprintf("%s:%s", *hostPtr, *portPtr)

	// Perform the scan
	result, scanErr := scanMySQL(hostPort)

	// Output JSON directly
	output, jsonErr := json.MarshalIndent(result, "", "  ")
	if jsonErr != nil {
		fmt.Fprintf(os.Stderr, "Error marshaling JSON: %v\n", jsonErr)
		os.Exit(1)
	}
	fmt.Println(string(output))

	// Exit with error code if anything failed
	if scanErr != nil {
		fmt.Fprintf(os.Stderr, "Scan error: %v\n", scanErr)
		os.Exit(1)
	}
}
