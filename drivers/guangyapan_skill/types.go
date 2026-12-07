package guangyapan_skill

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// flexInt64 unmarshals JSON numbers or quoted decimal strings into int64.
type flexInt64 int64

func (v *flexInt64) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*v = 0
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			*v = 0
			return nil
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid integer string %q: %w", s, err)
		}
		*v = flexInt64(n)
		return nil
	}
	var n int64
	if err := json.Unmarshal(trimmed, &n); err != nil {
		return err
	}
	*v = flexInt64(n)
	return nil
}

// flexInt unmarshals JSON numbers or quoted decimal strings into int.
type flexInt int

func (v *flexInt) UnmarshalJSON(data []byte) error {
	var n flexInt64
	if err := n.UnmarshalJSON(data); err != nil {
		return err
	}
	*v = flexInt(n)
	return nil
}

type apiEnvelope struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
}

type tokenResp struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	Sub          string `json:"sub"`
	Code         int    `json:"code"`
	Msg          string `json:"msg"`
	Message      string `json:"message"`
	Error        string `json:"error"`
	ErrorCode    int    `json:"error_code"`
	ErrorDesc    string `json:"error_description"`
}

type deviceCodeResp struct {
	DeviceCode              string `json:"device_code"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ShortURIComplete        string `json:"short_uri_complete"`
	ExpiresIn               int64  `json:"expires_in"`
	Interval                int64  `json:"interval"`
	Error                   string `json:"error"`
	ErrorDescription        string `json:"error_description"`
}

type listResp struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data struct {
		Total    *int       `json:"total"`
		Page     int        `json:"page"`
		PageSize int        `json:"pageSize"`
		HasMore  *bool      `json:"hasMore"`
		List     []fileItem `json:"list"`
	} `json:"data"`
}

type fileItem struct {
	FileID    string    `json:"fileId"`
	ParentID  string    `json:"parentId"`
	FileName  string    `json:"fileName"`
	FileSize  flexInt64 `json:"fileSize"`
	ResType   int       `json:"resType"`
	CTime     int64     `json:"ctime"`
	UTime     int64     `json:"utime"`
	Thumbnail string    `json:"thumbnail"`
}

type downloadResp struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data struct {
		SignedURL   string `json:"signedURL"`
		DownloadURL string `json:"downloadUrl"`
		RequestID   string `json:"requestId"`
	} `json:"data"`
}

type createDirResp struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data struct {
		FileID   string `json:"fileId"`
		FileName string `json:"fileName"`
		DirName  string `json:"dirName"`
		ResType  int    `json:"resType"`
		CTime    int64  `json:"ctime"`
		UTime    int64  `json:"utime"`
	} `json:"data"`
}

type commonResp struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
}

// taskResp is used for async operations (move, copy) that return a task ID.
type taskResp struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data struct {
		TaskID string `json:"taskId"`
	} `json:"data"`
}

type taskStatusResp struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data struct {
		Status flexInt `json:"status"`
		Detail struct {
			Code int    `json:"code"`
			Msg  string `json:"msg"`
		} `json:"detail"`
	} `json:"data"`
}

type uploadTokenResp struct {
	Code int             `json:"code"`
	Msg  string          `json:"msg"`
	Data uploadTokenData `json:"data"`
}

type uploadTokenData struct {
	TaskID          string  `json:"taskId"`
	AlreadyDone     bool    `json:"-"`
	ObjectPath      string  `json:"objectPath"`
	Provider        flexInt `json:"provider"`
	Region          string  `json:"region"`
	BucketName      string  `json:"bucketName"`
	EndPoint        string  `json:"endPoint"`
	FullEndPoint    string  `json:"fullEndPoint"`
	Callback        string  `json:"callback"`
	CallbackVar     string  `json:"callbackVar"`
	AccessKeyID     string  `json:"accessKeyID"`
	SecretAccessKey string  `json:"secretAccessKey"`
	SessionToken    string  `json:"sessionToken"`
	Creds           struct {
		AccessKeyID     string `json:"accessKeyID"`
		SecretAccessKey string `json:"secretAccessKey"`
		SessionToken    string `json:"sessionToken"`
		Expiration      string `json:"expiration"`
	} `json:"creds"`
	FileInfo *fileItem `json:"fileInfo"`
	// Inline file fields returned directly on some instant-upload responses.
	FileID   string    `json:"fileId"`
	ParentID string    `json:"parentId"`
	FileName string    `json:"fileName"`
	FileSize flexInt64 `json:"fileSize"`
	ResType  int       `json:"resType"`
	CTime    int64     `json:"ctime"`
	UTime    int64     `json:"utime"`
}

func (u *uploadTokenData) inlineFile() *fileItem {
	if u == nil {
		return nil
	}
	if u.FileInfo != nil && strings.TrimSpace(u.FileInfo.FileID) != "" {
		return u.FileInfo
	}
	if strings.TrimSpace(u.FileID) != "" {
		return &fileItem{
			FileID:   u.FileID,
			ParentID: u.ParentID,
			FileName: u.FileName,
			FileSize: u.FileSize,
			ResType:  u.ResType,
			CTime:    u.CTime,
			UTime:    u.UTime,
		}
	}
	return nil
}

type checkFlashResp struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data struct {
		CanFlashUpload bool   `json:"canFlashUpload"`
		TaskID         string `json:"taskId"`
	} `json:"data"`
}

type taskInfoResp struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data struct {
		FileInfo *fileItem `json:"fileInfo"`
		FileID   string    `json:"fileId"`
		ParentID string    `json:"parentId"`
		FileName string    `json:"fileName"`
		FileSize flexInt64 `json:"fileSize"`
		ResType  int       `json:"resType"`
		CTime    int64     `json:"ctime"`
		UTime    int64     `json:"utime"`
	} `json:"data"`
}

func (r *taskInfoResp) resolvedFile() *fileItem {
	if r == nil {
		return nil
	}
	if r.Data.FileInfo != nil && strings.TrimSpace(r.Data.FileInfo.FileID) != "" {
		return r.Data.FileInfo
	}
	if strings.TrimSpace(r.Data.FileID) != "" {
		return &fileItem{
			FileID:   r.Data.FileID,
			ParentID: r.Data.ParentID,
			FileName: r.Data.FileName,
			FileSize: r.Data.FileSize,
			ResType:  r.Data.ResType,
			CTime:    r.Data.CTime,
			UTime:    r.Data.UTime,
		}
	}
	return nil
}

// assetsInfoResp is the response for storage details query.
type assetsInfoResp struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data struct {
		TotalSpaceSize flexInt64 `json:"totalSpaceSize"`
		UsedSpaceSize  flexInt64 `json:"usedSpaceSize"`
	} `json:"data"`
}

func unixOrZero(v int64) time.Time {
	if v <= 0 {
		return time.Time{}
	}
	return time.Unix(v, 0)
}
