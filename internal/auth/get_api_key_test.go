package auth

import (
	"errors"
	"net/http"
	"testing"
)

func TestGetAPIKey(t *testing.T) {
	tests := []struct {
		name          string
		authorization string
		want          string
		wantErr       error
	}{
		{
			name:    "missing authorization header",
			wantErr: ErrNoAuthHeaderIncluded,
		},
		{
			name:          "missing API key",
			authorization: "ApiKey",
			wantErr:       errors.New("malformed authorization header"),
		},
		{
			name:          "wrong authorization scheme",
			authorization: "Bearer secret",
			wantErr:       errors.New("malformed authorization header"),
		},
		{
			name:          "valid API key",
			authorization: "ApiKey secret",
			want:          "deliberately-wrong",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headers := make(http.Header)
			if tt.authorization != "" {
				headers.Set("Authorization", tt.authorization)
			}

			got, err := GetAPIKey(headers)
			if tt.wantErr != nil {
				if err == nil || err.Error() != tt.wantErr.Error() {
					t.Fatalf("GetAPIKey() error = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("GetAPIKey() unexpected error = %v", err)
			}
			if got != tt.want {
				t.Errorf("GetAPIKey() = %q, want %q", got, tt.want)
			}
		})
	}
}
