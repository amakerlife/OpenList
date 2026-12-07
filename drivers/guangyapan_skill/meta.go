package guangyapan_skill

import (
	"github.com/OpenListTeam/OpenList/v4/internal/driver"
	"github.com/OpenListTeam/OpenList/v4/internal/op"
)

type Addition struct {
	RootPath        string `json:"root_path" help:"Full path in GuangYaPan cloud drive"`
	AccessToken     string `json:"access_token" help:"Bearer access token; optional when refresh_token is provided"`
	RefreshToken    string `json:"refresh_token" help:"OAuth refresh token; leave empty to start QR login"`
	ClientID        string `json:"client_id" default:"atcFkeidp8ndm9yC" help:"OAuth client ID"`
	DeviceID        string `json:"device_id" help:"Optional persistent UUIDv5 device ID; auto-generated when empty"`
	DeviceCode      string `json:"device_code" ignore:"true"`
	VerificationURI string `json:"verification_uri" ignore:"true"`
	DeviceExpiresAt string `json:"device_expires_at" ignore:"true"`
	DeviceInterval  int    `json:"device_interval" ignore:"true"`
	PageSize        int    `json:"page_size" type:"number" default:"100" help:"Items per page (1-100)"`
	OrderBy         int    `json:"order_by" type:"number" options:"0,1,2,3,4" default:"3" help:"Sort field used by the file list"`
	SortType        int    `json:"sort_type" type:"number" options:"0,1" default:"1" help:"Sort direction used by the file list"`
}

var config = driver.Config{
	Name:              "GuangYaPan Skill",
	DefaultRoot:       "",
	CheckStatus:       true,
	Alert:             "info|Uses GuangYaPan Skill OAuth device login. Save once to display a QR code, scan it with the GuangYaPan App, then save again to finish login. You can also provide access_token or refresh_token directly.",
	NoOverwriteUpload: true,
}

func init() {
	op.RegisterDriver(func() driver.Driver {
		return &GuangYaPanSkill{}
	})
}
