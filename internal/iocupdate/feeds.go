package iocupdate

// Feed definitions — port of legacy IOC_FEEDS / JSON_FEEDS.
// All sources are free, no authentication required.

const (
	feodoURL   = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
	sslblURL   = "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt"
	c2intelURL = "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/IPC2s-30day.csv"
	c2trackURL = "https://raw.githubusercontent.com/montysecurity/C2-Tracker/main/data/all.txt"
	etCompURL  = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
	cinsscoreU = "https://cinsscore.com/list/ci-badguys.txt"
	dsideIPsU  = "https://osint.digitalside.it/Threat-Intel/lists/latestips.txt"

	urlhausURL  = "https://urlhaus.abuse.ch/downloads/text_online/"
	openphishU  = "https://openphish.com/feed.txt"
	tfoxHostU   = "https://threatfox.abuse.ch/downloads/hostfile/"
	phishArmyU  = "https://phishing.army/download/phishing_army_blocklist.txt"
	dsideDomU   = "https://osint.digitalside.it/Threat-Intel/lists/latestdomains.txt"
	threatviewD = "https://threatview.io/Downloads/DOMAIN-High-Confidence-Feed.txt"

	botvrijU    = "https://www.botvrij.eu/data/ioclist.sha256"
	threatviewH = "https://threatview.io/Downloads/SHA-HASH-FEED.txt"

	torListURL = "https://www.dan.me.uk/torlist/?exit"

	cacertURL = "https://curl.se/ca/cacert.pem"

	kevURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

type parserFunc func(raw string) map[string]bool

type textFeed struct {
	Name    string
	URL     string
	Target  string // relative to sigpack/tp/
	IocType string
	Parse   parserFunc
}

type jsonFeed struct {
	Name   string
	URL    string
	Target string // relative to sigpack/tp/
}

var textFeeds = []textFeed{
	// ---- bad_ips.txt ----
	{"Feodo Tracker", feodoURL, "bad_ips.txt", "Malicious IPs", parsePlainLines},
	{"SSL Blacklist", sslblURL, "bad_ips.txt", "Malicious IPs", parsePlainLines},
	{"C2 Intel Feeds", c2intelURL, "bad_ips.txt", "Malicious IPs", parseC2IntelCSV},
	{"C2-Tracker All Frameworks", c2trackURL, "bad_ips.txt", "Malicious IPs", parsePlainLines},
	{"Proofpoint ET Compromised", etCompURL, "bad_ips.txt", "Malicious IPs", parsePlainLines},
	{"CINSscore Bad IPs", cinsscoreU, "bad_ips.txt", "Malicious IPs", parsePlainLines},
	{"DigitalSide Latest IPs", dsideIPsU, "bad_ips.txt", "Malicious IPs", parsePlainLines},
	// ---- bad_domains.txt ----
	{"URLhaus", urlhausURL, "bad_domains.txt", "Malicious Domains", parseURLhausDomains},
	{"OpenPhish", openphishU, "bad_domains.txt", "Malicious Domains", parseURLhausDomains},
	{"ThreatFox Domains", tfoxHostU, "bad_domains.txt", "Malicious Domains", parseHostfile},
	{"Phishing Army", phishArmyU, "bad_domains.txt", "Malicious Domains", parsePlainLines},
	{"DigitalSide Domains", dsideDomU, "bad_domains.txt", "Malicious Domains", parsePlainLines},
	{"threatview.io Domains", threatviewD, "bad_domains.txt", "Malicious Domains", parsePlainLines},
	// ---- bad_hashes.txt ----
	{"Botvrij SHA256", botvrijU, "bad_hashes.txt", "Malicious Hashes (SHA256)", parsePlainLines},
	{"threatview.io SHA", threatviewH, "bad_hashes.txt", "Malicious Hashes (SHA256)", parsePlainLines},
	// ---- tor_exits.txt ----
	{"Tor Exit Nodes", torListURL, "tor_exits.txt", "Tor Exit Nodes", parsePlainLines},
	// ---- trusted_roots.txt ----
	{"Mozilla Root CA bundle", cacertURL, "trusted_roots.txt", "sha256", parseTrustedRoots},
}

var jsonFeeds = []jsonFeed{
	{"CISA KEV (Known Exploited Vulnerabilities)", kevURL, "cve_database.json"},
}
