package main

import (
	"testing"
)

func TestParseHandshake_TableDriven(t *testing.T) {
	tests := []struct {
		name          string
		data          []byte
		expectError   bool
		expectVersion string
		expectSaltLen int
		expectPlugin  string
	}{
		{
			name: "Minimal handshake pre-4.1",
			data: []byte{
				0x0A,
				'5', '.', '7', '.', '0', 0x00,
				1, 0, 0, 0,
				1, 2, 3, 4, 5, 6, 7, 8,
				0x00,
				0x0F, 0x00,
				0x08,
				0x02, 0x00,
				0x00, 0x00,
			},
			expectError:   false,
			expectVersion: "5.7.0",
			expectSaltLen: 9, // 8 bytes + NULL
			expectPlugin:  "mysql_old_password",
		},
		{
			name: "Protocol 41 with plugin auth",
			data: []byte{
				0x0A,
				'8', '.', '0', '.', '2', '5', 0x00,
				10, 0, 0, 0,
				1, 2, 3, 4, 5, 6, 7, 8,
				0x00,
				0xFF, 0xFF,
				0x21,
				0x02, 0x00,
				0xFF, 0xFF,
				0x10,
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				9, 10, 11, 12, 13, 14, 15, 0x00,
				'm', 'y', 's', 'q', 'l', '_', 'n', 'a', 0x00,
			},
			expectError:   false,
			expectVersion: "8.0.25",
			expectSaltLen: 16,
			expectPlugin:  "mysql_na",
		},
		{
			name: "Malformed server version (no NULL)",
			data: []byte{
				0x0A,
				'5', '.', '7', '.', '0', // missing NULL
			},
			expectError: true,
		},
		{
			name: "Missing salt part2",
			data: []byte{
				0x0A,
				'5', '.', '7', '.', '0', 0x00,
				1, 0, 0, 0,
				1, 2, 3, 4, 5, 6, 7, 8,
				0x00,
				0xFF, 0xFF,
				0x08,
				0x02, 0x00,
				0xFF, 0xFF,
				0x20,
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			},
			expectError:   false,
			expectSaltLen: 8, // only part1
		},
		{
			name: "Protocol 41 without plugin auth",
			data: []byte{
				0x0A,
				'5', '.', '7', '.', '0', 0x00,
				1, 0, 0, 0,
				1, 2, 3, 4, 5, 6, 7, 8,
				0x00,
				0xFF, 0xFF, // CLIENT_PROTOCOL_41
				0x08,
				0x02, 0x00,
				0xF7, 0xFF, // no CLIENT_PLUGIN_AUTH
				0x10,
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				9, 10, 11, 12, 13, 14, 15, 0x00,
			},
			expectError:   false,
			expectPlugin:  "mysql_native_password",
			expectSaltLen: 16,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, err := parseHandshake(tt.data)
			if tt.expectError {
				if err == nil {
					t.Fatalf("Expected error but got none")
				}
				return
			}

			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}

			if tt.expectVersion != "" && h.ServerVersion != tt.expectVersion {
				t.Errorf("Expected version %s, got %s", tt.expectVersion, h.ServerVersion)
			}

			if tt.expectSaltLen != 0 && len(h.Salt) != tt.expectSaltLen {
				t.Errorf("Expected salt length %d, got %d", tt.expectSaltLen, len(h.Salt))
			}

			if tt.expectPlugin != "" && h.AuthPluginName != tt.expectPlugin {
				t.Errorf("Expected plugin %s, got %s", tt.expectPlugin, h.AuthPluginName)
			}
		})
	}
}
