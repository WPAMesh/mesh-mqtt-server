package registry

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"sync"

	"github.com/kabili207/mesh-mqtt-server/internal/web"
)

var assetVersions sync.Map

// asset is the address of a static file, with a version that changes when the
// file does. Cloudflare and browsers cache static files for hours.
func asset(name string) string {
	version, ok := assetVersions.Load(name)
	if !ok {
		content, err := fs.ReadFile(web.ContentFS, "static/"+name)
		if err != nil {
			return "/static/" + name
		}
		sum := sha256.Sum256(content)
		version = hex.EncodeToString(sum[:4])
		assetVersions.Store(name, version)
	}
	return "/static/" + name + "?v=" + version.(string)
}
