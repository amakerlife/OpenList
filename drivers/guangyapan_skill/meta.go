package guangyapan_skill

import (
	"github.com/OpenListTeam/OpenList/v4/internal/driver"
	"github.com/OpenListTeam/OpenList/v4/internal/op"
)

type Addition struct {
	RootPath     string `json:"root_path" help:"Full path in GuangYaPan cloud drive"`
	AccessToken  string `json:"access_token" help:"Bearer access token; optional when refresh_token is provided"`
	RefreshToken string `json:"refresh_token" help:"OAuth refresh token; leave empty to open web login link"`
	ClientID     string `json:"client_id" default:"atcFkeidp8ndm9yC" help:"OAuth client ID"`
	DeviceID     string `json:"device_id" help:"Optional persistent UUIDv5 device ID; auto-generated when empty"`
	PageSize     int    `json:"page_size" type:"number" default:"100" help:"Items per page (1-100)"`
	OrderBy      int    `json:"order_by" type:"number" options:"0,1,2,3,4" default:"3" help:"Sort field used by the file list"`
	SortType     int    `json:"sort_type" type:"number" options:"0,1" default:"1" help:"Sort direction used by the file list"`
}

var config = driver.Config{
	Name:              "GuangYaPan Skill",
	DefaultRoot:       "",
	CheckStatus:       true,
	Alert:             "info|Leave tokens empty and save once to get a web login link (supports phone SMS verification with captcha and App QR scan). Complete login in the opened page to save tokens automatically, or provide access_token / refresh_token directly.",
	NoOverwriteUpload: true,
}

func init() {
	op.RegisterDriver(func() driver.Driver {
		return &GuangYaPanSkill{}
	})
}
