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

// geistPixelWoff2 is the Geist Pixel Circle display face (Vercel Geist
// Pixel family, SIL OFL), embedded so the report stays fully offline.
//
//go:embed assets/geistpixel-circle.woff2
var geistPixelWoff2 []byte

// displayFontCSS returns an offline-safe @font-face rule for the
// display face, with the woff2 inlined as a base64 data URI.
func displayFontCSS() string {
	return "@font-face{font-family:'Geist Pixel';" +
		"src:url(data:font/woff2;base64," +
		base64.StdEncoding.EncodeToString(geistPixelWoff2) +
		") format('woff2');font-display:swap}"
}
