// internal/signature/sources.go
package signature

import (
	"time"
)

type Source struct {
    Name       string
    URL        string        // download URL (use %s for auth key placeholder)
    AuthEnvKey string        // env var name, empty if no auth needed
    Format     string        // "zip_csv", "zip_sqlite", "txt", "sqlite", "cvd"
    RateLimit  time.Duration // minimum delay between requests to this source
    MaxRetries int
    Headers    map[string]string
}

var Sources = []Source{
	// No Auth Required
	{
		Name:       "romainmarcoux_sha256",
		URL:        "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt",
		Format:     "txt",
		MaxRetries: 3,
	},
	{
		Name:       "romainmarcoux_md5",
		URL:        "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-md5-aa.txt",
		Format:     "txt",
		MaxRetries: 3,
	},
	{
		Name:       "romainmarcoux_sha1",
		URL:        "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha1-aa.txt",
		Format:     "txt",
		MaxRetries: 3,
	},
	{
		Name:       "malwarehashdb",
		URL:        "https://github.com/CYB3RMX/MalwareHashDB/raw/main/MalwareHashDB.db",
		Format:     "sqlite",
		MaxRetries: 3,
	},

    // No Auth, Large Files 
	{
		Name:       "clamav_main",
		URL:        "https://database.clamav.net/main.cvd",
		Format:     "cvd",
		MaxRetries: 3,
	},
	{
		Name:       "clamav_daily",
		URL:        "https://database.clamav.net/daily.cvd",
		Format:     "cvd",
		MaxRetries: 3,
	},

	// No Auth, Allowlist (goes into separate table) 
	{
		Name:       "nsrl",
		URL:        "https://s3.amazonaws.com/rds.nsrl.nist.gov/RDS/current/RDS_modern_minimal.zip",
		Format:     "zip_sqlite",
		MaxRetries: 3,
	},

	// Auth Required (abuse.ch) 
	{
		Name:       "malwarebazaar",
		URL:        "https://mb-api.abuse.ch/files/exports/full.csv.zip?auth-key=%s",
		AuthEnvKey: "GOGUARD_ABUSEACH_KEY",
		Format:     "zip_csv",
		MaxRetries: 3,
	},
	{
		Name:       "threatfox",
		URL:        "https://threatfox-api.abuse.ch/files/exports/full.csv.zip?auth-key=%s",
		AuthEnvKey: "GOGUARD_ABUSEACH_KEY",
		Format:     "zip_csv",
		MaxRetries: 3,
	},

	
}
// VirusShareConfig is handled separately from Sources
// because it requires 500 sequential downloads with a session cookie
// and resume capability — not a single GET like everything above
var VirusShareConfig = Source{
	Name:       "virusshare",
	URL:        "https://virusshare.com/hashfiles/VirusShare_%05d.md5",
	AuthEnvKey: "GOGUARD_VIRUSSHARE_COOKIE",
	Format:     "txt",
	RateLimit:  3 * time.Second,
	MaxRetries: 3,
	Headers:    map[string]string{"Cookie": "PHPSESSID=%s"},
}

// VirusShareFileCount is the total number of hash list files (0-499)
var VirusShareFileCount = 500

// VirusShareAPI is for runtime hash lookups during scanning
// NOT for bulk import — 4 req/min limit makes bulk impossible
// TODO:Build this into internal/signature/enrichment.go later
var VirusShareAPI = Source{
	Name:       "virusshare_api",
	URL:        "https://virusshare.com/apiv2/quick?apikey=%s&hash=%s",
	AuthEnvKey: "GOGUARD_VIRUSSHARE_KEY",
	Format:     "json",
	RateLimit:  15 * time.Second,
	MaxRetries: 2,
}
