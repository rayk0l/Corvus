package certstore

import "strings"

// Trusted root CA issuers — port of the legacy Sprint-7-final
// TRUSTED_ROOT_ISSUERS list plus enterprise appliance patterns.

// trustedIssuerList is converted to a lookup set at init.
var trustedIssuerList = []string{
	// Microsoft
	"microsoft", "microsoft corporation",
	"microsoft root certificate authority",
	"microsoft root certificate authority 2010",
	"microsoft root certificate authority 2011",
	"microsoft root authority",
	"microsoft code signing pca", "microsoft code signing pca 2011",
	"microsoft time-stamp pca",
	"microsoft authenticode(tm) root authority",
	"microsoft ecc root certificate authority 2017",
	"microsoft rsa root certificate authority 2017",
	"microsoft identity verification root certificate authority 2020",
	"microsoft ecc product root certificate authority 2018",
	// DigiCert
	"digicert", "digicert global root ca", "digicert global root g2",
	"digicert global root g3", "digicert trusted root g4",
	"digicert high assurance ev root ca", "digicert assured id root ca",
	"digicert assured id root g2", "digicert assured id root g3",
	// GlobalSign
	"globalsign", "globalsign root ca", "globalsign root ca - r2",
	"globalsign root ca - r3", "globalsign root ca - r6",
	"globalsign root e46", "globalsign root r46",
	// Comodo / Sectigo
	"comodo", "comodo rsa certification authority",
	"comodo ecc certification authority", "sectigo", "usertrust",
	"usertrust rsa certification authority",
	"usertrust ecc certification authority", "aaa certificate services",
	// Let's Encrypt / ISRG
	"isrg root x1", "isrg root x2",
	// GoDaddy / Starfield
	"go daddy root certificate authority - g2",
	"go daddy class 2 certification authority",
	"starfield root certificate authority - g2",
	"starfield class 2 certification authority",
	"starfield services root certificate authority - g2",
	"starfield services root certificate authority",
	// Entrust
	"entrust", "entrust root certification authority",
	"entrust root certification authority - g2",
	"entrust root certification authority - g4",
	"entrust.net certification authority (2048)",
	// VeriSign legacy
	"verisign", "verisign trust network",
	"verisign class 3 public primary certification authority - g5",
	"verisign class 3 public primary certification authority - g4",
	"verisign class 3 public primary certification authority - g3",
	"verisign universal root certification authority",
	"class 3 public primary certification authority",
	"class 2 public primary certification authority",
	"class 1 public primary certification authority",
	"no liability accepted",
	// Thawte
	"thawte", "thawte primary root ca", "thawte primary root ca - g2",
	"thawte primary root ca - g3", "thawte premium server ca",
	"thawte server ca", "thawte timestamping ca",
	// GeoTrust
	"geotrust", "geotrust global ca",
	"geotrust primary certification authority",
	"geotrust primary certification authority - g2",
	"geotrust primary certification authority - g3",
	// Amazon / Google / Apple
	"amazon", "amazon root ca 1", "amazon root ca 2", "amazon root ca 3",
	"amazon root ca 4",
	"google trust services llc", "gts root r1", "gts root r2",
	"gts root r3", "gts root r4",
	"apple", "apple root ca", "apple root ca - g2", "apple root ca - g3",
	// Baltimore / CyberTrust / IdenTrust
	"baltimore cybertrust root", "gte cybertrust global root",
	"cybertrust global root",
	"dst root ca x3", "identrust", "identrust commercial root ca 1",
	// AddTrust legacy
	"addtrust external ca root", "addtrust class 1 ca root",
	"addtrust qualified ca root",
	// Others
	"certum", "certum ca", "certum trusted network ca",
	"certum trusted network ca 2",
	"actalis authentication root ca",
	"buypass class 2 root ca", "buypass class 3 root ca",
	"quovadis root ca 2", "quovadis root ca 3 g3",
	"t-telesec globalroot class 2", "t-telesec globalroot class 3",
	"swisscom root ca 2", "swisscom root ev ca 2",
	"ssl.com root certification authority rsa",
	"ssl.com root certification authority ecc",
	"ssl.com ev root certification authority rsa r2",
	"atos trustedroot 2011",
	"atos trustedroot root ca rsa tls 2021",
	"atos trustedroot root ca ecc tls 2021",
	"e-tugra certification authority",
	"e-tugra global root ca rsa v3", "e-tugra global root ca ecc v3",
	"certigna", "certigna root ca",
	"hongkong post root ca 3", "izenpe.com",
	"oiste wisekey global root gb ca", "oiste wisekey global root gc ca",
	"d-trust root class 3 ca 2 2009", "d-trust root class 3 ca 2 ev 2009",
	"naver global root certification authority",
	"xramp global certification authority",
	"telia root ca v2", "teliasonera root ca v1",
	"emsign root ca - g1", "emsign root ca - c1",
	"emsign ecc root ca - g3", "emsign ecc root ca - c3",
	"harica tls rsa root ca 2021", "harica tls ecc root ca 2021",
	"ac raiz fnmt-rcm", "ac raiz fnmt-rcm servidores seguros",
	"autoridad de certificacion firmaprofesional cif a62634068",
	"tubitak kamu sm ssl kok sertifikasi - surum 1",
	"state of the netherlands", "governo italiano", "i.ca",
	"netlock", "microsec", "certia", "ca disig root r2",
	"trustcor rootcert ca-1", "trustcor rootcert ca-2", "trustcor eca-1",
	"security communication rootca2", "security communication rootca3",
	"security communication ecc rootca1", "secom trust systems co",
	"hellenic academic and research institutions",
	"forticlient", "fortinet", "fctems",
	// Sprint 7 additions (public roots observed as field FPs)
	"utn-userfirst-object", "utn-userfirst-hardware",
	"utn-userfirst-client authentication and email",
	"securetrust ca", "trustwave global certification authority",
	"trustwave global root",
	"swisssign gold ca - g2", "swisssign platinum ca - g2",
	"gdca trustauth r5", "certsign root ca g2", "certinomis - root ca",
}

var trustedRootIssuers = func() map[string]bool {
	m := make(map[string]bool, len(trustedIssuerList))
	for _, s := range trustedIssuerList {
		m[s] = true
	}
	return m
}()

// IsTrustedIssuer mirrors legacy _is_trusted_issuer: exact match,
// prefix match, and significant-prefix-in-first-segment.
func IsTrustedIssuer(name string) bool {
	n := normalize(name)
	if n == "" {
		return false
	}
	if trustedRootIssuers[n] {
		return true
	}
	for t := range trustedRootIssuers {
		if stringsHasPrefix(n, t+" ") || stringsContains(firstSegment(n), t) {
			return true
		}
	}
	return false
}

func firstSegment(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == ',' {
			return s[:i]
		}
	}
	return s
}

// Weak signature algorithm OIDs -> friendly name + default risk weight.
var weakAlgorithms = map[string]string{
	"1.2.840.113549.1.1.2": "MD2-RSA",
	"1.2.840.113549.1.1.4": "MD5-RSA",
	"1.2.840.113549.1.1.5": "SHA1-RSA",
	"1.3.14.3.2.29":        "SHA1-RSA (legacy OID)",
}

func normalize(s string) string {
	return strings.ToLower(strings.TrimSpace(strings.Trim(s, ".")))
}

func stringsHasPrefix(s, p string) bool {
	return len(s) >= len(p) && s[:len(p)] == p
}

func stringsContains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
