// Package technitium implements a DNS record management client compatible
// with the libdns interfaces for Technitium DNS Server.
// It uses the Technitium HTTP API (not TSIG) for DNS challenge management.
package technitium

import (
	"context"
	"fmt"
	"sync"

	"github.com/libdns/libdns"
)

// Provider facilitates DNS record manipulation with Technitium DNS Server.
type Provider struct {
	// ServerURL is the base URL of the Technitium DNS server,
	// e.g. "http://dns.example.com:5380"
	ServerURL string `json:"server_url"`

	// APIToken is the Technitium API token (created in the web UI under Settings > API).
	// This is used instead of TSIG — all requests are authenticated via this token.
	APIToken string `json:"api_token"`

	client *technitiumClient
	mu     sync.Mutex
}

func (p *Provider) getClient() *technitiumClient {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.client == nil {
		p.client = &technitiumClient{
			serverURL: p.ServerURL,
			apiToken:  p.APIToken,
		}
	}
	return p.client
}

// GetRecords lists all the records in the zone.
func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	client := p.getClient()
	return client.getRecords(ctx, zone)
}

// AppendRecords adds records to the zone. It returns the records that were added.
func (p *Provider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	client := p.getClient()
	var added []libdns.Record
	for _, rec := range records {
		r, err := client.addRecord(ctx, zone, rec)
		if err != nil {
			return added, fmt.Errorf("adding record %v: %w", rec, err)
		}
		added = append(added, r)
	}
	return added, nil
}

// SetRecords sets the records in the zone, either by updating existing records
// or creating new ones. It returns the updated records.
func (p *Provider) SetRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	client := p.getClient()
	var set []libdns.Record
	for _, rec := range records {
		r, err := client.updateOrCreateRecord(ctx, zone, rec)
		if err != nil {
			return set, fmt.Errorf("setting record %v: %w", rec, err)
		}
		set = append(set, r)
	}
	return set, nil
}

// DeleteRecords deletes the records from the zone. It returns the records that were deleted.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	client := p.getClient()
	var deleted []libdns.Record
	for _, rec := range records {
		err := client.deleteRecord(ctx, zone, rec)
		if err != nil {
			return deleted, fmt.Errorf("deleting record %v: %w", rec, err)
		}
		deleted = append(deleted, rec)
	}
	return deleted, nil
}

// Interface guards
var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
)
