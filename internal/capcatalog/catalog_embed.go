package capcatalog

import (
	_ "embed"

	"github.com/arveykao/cloud-safeguard/internal/model"
)

// The cloud catalogs written by cmd/catgen (CONTRACT §17.15).

//go:embed catalogdata/aws.json.gz
var awsCatalog []byte

//go:embed catalogdata/aliyun.json.gz
var aliyunCatalog []byte

func init() {
	embeddedCatalogs = map[model.ProviderType][]byte{model.ProviderAWS: awsCatalog, model.ProviderAliyun: aliyunCatalog}
}
