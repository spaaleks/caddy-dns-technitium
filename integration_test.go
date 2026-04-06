//go:build integration

package technitium

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

const (
	defaultServerURL = "http://localhost:5380"
	defaultUser      = "admin"
	defaultPass      = "admin"
	testZone         = "example.com"
)

func getServerURL() string {
	if v := os.Getenv("TECHNITIUM_URL"); v != "" {
		return v
	}
	return defaultServerURL
}

func login(t *testing.T, serverURL string) string {
	t.Helper()

	user := defaultUser
	if v := os.Getenv("TECHNITIUM_USER"); v != "" {
		user = v
	}
	pass := defaultPass
	if v := os.Getenv("TECHNITIUM_PASS"); v != "" {
		pass = v
	}

	resp, err := http.Get(serverURL + "/api/user/login?" + url.Values{
		"user": {user},
		"pass": {pass},
	}.Encode())
	if err != nil {
		t.Fatalf("login request failed: %v", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	var result struct {
		Status string `json:"status"`
		Token  string `json:"token"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("login response parse error: %v (body: %s)", err, body)
	}
	if result.Status != "ok" {
		t.Fatalf("login failed: %s", body)
	}
	return result.Token
}

func createZone(t *testing.T, serverURL, token, zone string) {
	t.Helper()

	resp, err := http.Get(serverURL + "/api/zones/create?" + url.Values{
		"token": {token},
		"zone":  {zone},
		"type":  {"Primary"},
	}.Encode())
	if err != nil {
		t.Fatalf("create zone request failed: %v", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	var result struct {
		Status       string `json:"status"`
		ErrorMessage string `json:"errorMessage"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("create zone response parse error: %v (body: %s)", err, body)
	}
	if result.Status != "ok" && result.ErrorMessage != fmt.Sprintf("Zone already exists: %s", zone) {
		t.Fatalf("create zone failed: %s", body)
	}
}

func deleteZone(t *testing.T, serverURL, token, zone string) {
	t.Helper()

	resp, err := http.Get(serverURL + "/api/zones/delete?" + url.Values{
		"token": {token},
		"zone":  {zone},
	}.Encode())
	if err != nil {
		t.Logf("delete zone request failed (cleanup): %v", err)
		return
	}
	defer resp.Body.Close()
}

func TestIntegration_TXTRecordCRUD(t *testing.T) {
	serverURL := getServerURL()

	client := &http.Client{Timeout: 2 * time.Second}
	_, err := client.Get(serverURL + "/api/user/login?user=admin&pass=admin")
	if err != nil {
		t.Skipf("Technitium not reachable at %s, skipping integration test: %v", serverURL, err)
	}

	token := login(t, serverURL)
	createZone(t, serverURL, token, testZone)
	t.Cleanup(func() {
		deleteZone(t, serverURL, token, testZone)
	})

	provider := &Provider{
		ServerURL: serverURL,
		APIToken:  token,
	}

	ctx := context.Background()
	zone := testZone + "."
	challengeValue := "test-challenge-token-" + fmt.Sprintf("%d", time.Now().UnixNano())

	t.Run("AppendRecords", func(t *testing.T) {
		records := []libdns.Record{
			libdns.TXT{
				Name: "_acme-challenge",
				Text: challengeValue,
				TTL:  300 * time.Second,
			},
		}

		added, err := provider.AppendRecords(ctx, zone, records)
		if err != nil {
			t.Fatalf("AppendRecords failed: %v", err)
		}
		if len(added) != 1 {
			t.Fatalf("expected 1 added record, got %d", len(added))
		}
	})

	t.Run("GetRecords", func(t *testing.T) {
		records, err := provider.GetRecords(ctx, zone)
		if err != nil {
			t.Fatalf("GetRecords failed: %v", err)
		}

		found := false
		for _, r := range records {
			if txt, ok := r.(libdns.TXT); ok {
				if txt.Name == "_acme-challenge" && txt.Text == challengeValue {
					found = true
					break
				}
			}
		}
		if !found {
			t.Fatalf("TXT record not found in zone records. Got %d records", len(records))
		}
	})

	t.Run("DeleteRecords", func(t *testing.T) {
		records := []libdns.Record{
			libdns.TXT{
				Name: "_acme-challenge",
				Text: challengeValue,
				TTL:  300 * time.Second,
			},
		}

		deleted, err := provider.DeleteRecords(ctx, zone, records)
		if err != nil {
			t.Fatalf("DeleteRecords failed: %v", err)
		}
		if len(deleted) != 1 {
			t.Fatalf("expected 1 deleted record, got %d", len(deleted))
		}
	})

	t.Run("VerifyDeletion", func(t *testing.T) {
		records, err := provider.GetRecords(ctx, zone)
		if err != nil {
			t.Fatalf("GetRecords after deletion failed: %v", err)
		}

		for _, r := range records {
			if txt, ok := r.(libdns.TXT); ok {
				if txt.Name == "_acme-challenge" && txt.Text == challengeValue {
					t.Fatalf("TXT record still exists after deletion")
				}
			}
		}
	})
}
