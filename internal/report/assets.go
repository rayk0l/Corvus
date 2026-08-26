package report

import (
	_ "embed"
	"encoding/base64"
)

// corvusIco is the project's raven logo, embedded so every report is
// fully self-contained (favicon + header mark) even offline.
//
//go:embed corvus.ico
var corvusIco []byte

var iconDataURI = base64.StdEncoding.EncodeToString(corvusIco)
