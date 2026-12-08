package guangyapan_skill

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/OpenListTeam/OpenList/v4/drivers/base"
	"github.com/OpenListTeam/OpenList/v4/internal/driver"
	"github.com/OpenListTeam/OpenList/v4/internal/errs"
	"github.com/OpenListTeam/OpenList/v4/internal/model"
	"github.com/go-resty/resty/v2"
	"github.com/google/uuid"
)

const (
	accountBaseURL       = "https://account.guangyapan.com"
	apiBaseURL           = "https://api.guangyapan.com"
	defaultClientID      = "atcFkeidp8ndm9yC"
	skillAgentName       = "OpenList"
	skillVersion         = "1.0.3"
	skillVersionCode     = "28"
	skillClientVersion   = "guangyapan-drive/" + skillVersion
	skillPlatformVersion = "13"
	skillSDKVersion      = "9.1.2"
	skillProtocolVersion = "301"
	skillRefreshAction   = "401"
	skillUserAgent       = "Mozilla/5.0 (X11; " + skillAgentName + ") AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 " + skillClientVersion

	maxPageSize = 100
)

var errAuthExpired = errors.New("GuangYaPan login session expired")

type deviceCodeResult struct {
	DeviceCode      string
	VerificationURI string
	ExpiresAt       time.Time
	Interval        int
}

type devicePollStatus int

const (
	devicePollPending devicePollStatus = iota
	devicePollSlowDown
	devicePollExpired
	devicePollDenied
	devicePollSucceeded
)

type devicePollResult struct {
	Status       devicePollStatus
	AccessToken  string
	RefreshToken string
	Sub          string
}

type GuangYaPanSkill struct {
	model.Storage
	Addition

	accountClient *resty.Client
	apiClient     *resty.Client

	resolvedRootFolderID string
	rootFolderResolved   bool

	loginSessionMu sync.Mutex
	loginSessionID string

	// refreshMu serializes token refresh calls; tokenMu protects AccessToken/RefreshToken reads/writes.
	// Lock ordering when both are acquired: refreshMu -> tokenMu.
	refreshMu sync.Mutex
	tokenMu   sync.RWMutex

	// apiRateLimit throttles requests per API endpoint so that batch operations
	// (e.g. copying many files cross-storage) don't flood the upstream API.
	apiRateLimit sync.Map
}

// apiRateInterval is the minimum gap between two requests to the same endpoint.
const apiRateInterval = 500 * time.Millisecond

func (d *GuangYaPanSkill) Config() driver.Config {
	return config
}

func (d *GuangYaPanSkill) GetAddition() driver.Additional {
	return &d.Addition
}

func skillAgentHeaders(deviceID string) map[string]string {
	headers := map[string]string{
		"Accept":             "application/json, text/plain, */*",
		"Content-Type":       "application/json",
		"User-Agent":         skillUserAgent,
		"X-Device-Name":      skillAgentName,
		"X-Device-Model":     skillAgentName,
		"X-Platform-Version": skillPlatformVersion,
		"Dt":                 skillPlatformVersion,
		"Av":                 skillVersion,
		"Vc":                 skillVersionCode,
	}
	if deviceID != "" {
		headers["Did"] = deviceID
		headers["X-Device-Id"] = deviceID
	}
	return headers
}

func (d *GuangYaPanSkill) Init(ctx context.Context) error {
	d.clearWebLoginSession()

	d.ClientID = strings.TrimSpace(d.ClientID)
	if d.ClientID == "" {
		d.ClientID = defaultClientID
	}
	d.DeviceID = normalizeSkillDeviceID(d.DeviceID)
	if d.DeviceID == "" {
		d.DeviceID = newSkillDeviceID()
	}
	if d.PageSize <= 0 || d.PageSize > maxPageSize {
		d.PageSize = maxPageSize
	}
	if d.OrderBy < 0 {
		d.OrderBy = 3
	}
	if d.SortType != 0 && d.SortType != 1 {
		d.SortType = 1
	}

	d.RootPath = strings.TrimSpace(d.RootPath)
	d.setTokens(strings.TrimSpace(d.AccessToken), strings.TrimSpace(d.RefreshToken))
	d.resolvedRootFolderID = ""
	d.rootFolderResolved = false

	commonHeaders := skillAgentHeaders(d.DeviceID)
	d.accountClient = base.NewRestyClient().
		SetBaseURL(accountBaseURL).
		SetHeaders(commonHeaders).
		SetHeaders(map[string]string{
			"X-Client-Id":        d.ClientID,
			"X-Client-Version":   skillClientVersion,
			"X-SDK-Version":      skillSDKVersion,
			"X-Protocol-Version": skillProtocolVersion,
		})

	d.apiClient = base.NewRestyClient().
		SetBaseURL(apiBaseURL).
		SetHeaders(commonHeaders)

	accessToken, refreshToken := d.getTokens()

	// Priority: access_token -> refresh_token -> web login link (phone SMS / QR).
	// Preserve existing credentials on transient/network errors instead of discarding them.
	if accessToken != "" {
		err := d.validateToken(ctx)
		if err == nil {
			return d.prepareRootFolder(ctx)
		}
		if !errors.Is(err, errAuthExpired) {
			return err
		}
		d.setTokens("", refreshToken)
	}
	if refreshToken != "" {
		err := d.refreshToken(ctx, accessToken, refreshToken)
		if err == nil {
			if err2 := d.validateToken(ctx); err2 == nil {
				return d.prepareRootFolder(ctx)
			} else if !errors.Is(err2, errAuthExpired) {
				return err2
			}
			d.setTokens("", "")
		} else if !errors.Is(err, errAuthExpired) {
			return err
		} else {
			d.setTokens("", "")
		}
	}

	return d.beginWebLogin(ctx)
}

func (d *GuangYaPanSkill) beginWebLogin(ctx context.Context) error {
	// Best-effort pre-fetch of device QR code for the secondary QR tab;
	// phone SMS login works even if this fails.
	initialQR, _ := d.requestDeviceCode(ctx)
	s, err := defaultWebLoginManager.createSession(d, initialQR)
	if err != nil {
		return fmt.Errorf("create web login session failed: %w", err)
	}
	d.loginSessionMu.Lock()
	oldID := d.loginSessionID
	d.loginSessionID = s.id
	d.loginSessionMu.Unlock()
	if oldID != "" && oldID != s.id {
		defaultWebLoginManager.removeSession(oldID)
	}
	return d.webLoginPrompt(s)
}

func (d *GuangYaPanSkill) clearWebLoginSession() {
	d.loginSessionMu.Lock()
	id := d.loginSessionID
	d.loginSessionID = ""
	d.loginSessionMu.Unlock()
	if id != "" {
		defaultWebLoginManager.removeSession(id)
	}
}

func (d *GuangYaPanSkill) Drop(ctx context.Context) error {
	d.clearWebLoginSession()
	return nil
}

func (d *GuangYaPanSkill) GetRoot(ctx context.Context) (model.Obj, error) {
	rootID, err := d.getRootFolderID(ctx)
	if err != nil {
		return nil, err
	}
	return &model.Object{
		ID:       rootID,
		Path:     "/",
		Name:     "root",
		Size:     0,
		Modified: d.Modified,
		IsFolder: true,
	}, nil
}

func (d *GuangYaPanSkill) List(ctx context.Context, dir model.Obj, args model.ListArgs) ([]model.Obj, error) {
	if err := d.ensureAccessToken(ctx); err != nil {
		return nil, err
	}

	parentID := dir.GetID()
	pageSize := clampPageSize(d.PageSize)

	const maxPage = 10000
	res := make([]model.Obj, 0, pageSize)
	seenPages := make(map[string]struct{})
	for page := 0; page < maxPage; page++ {
		var resp listResp
		body := map[string]any{
			"parentId":          parentID,
			"page":              page,
			"pageSize":          pageSize,
			"dirType":           0,
			"orderBy":           d.OrderBy,
			"sortType":          d.SortType,
			"fileTypes":         []int{},
			"resType":           0,
			"needPlayRecord":    false,
			"needSubFolderStat": true,
		}
		if err := d.postAPI(ctx, "/userres/v1/file/get_file_list", body, &resp); err != nil {
			return nil, err
		}
		if len(resp.Data.List) > 0 {
			sig := pageFingerprint(resp.Data.List)
			if _, dup := seenPages[sig]; dup {
				return nil, errors.New("file list pagination did not advance")
			}
			seenPages[sig] = struct{}{}
		}
		for _, item := range resp.Data.List {
			res = append(res, &model.ObjThumb{
				Object: model.Object{
					ID:       item.FileID,
					Path:     parentID,
					Name:     item.FileName,
					Size:     int64(item.FileSize),
					Modified: unixOrZero(item.UTime),
					Ctime:    unixOrZero(item.CTime),
					IsFolder: item.ResType == 2,
				},
				Thumbnail: model.Thumbnail{Thumbnail: item.Thumbnail},
			})
		}
		if !hasNextListPage(resp.Data.HasMore, resp.Data.Total, resp.Data.PageSize, pageSize, len(resp.Data.List), len(res)) {
			break
		}
	}
	return res, nil
}

func (d *GuangYaPanSkill) Link(ctx context.Context, file model.Obj, args model.LinkArgs) (*model.Link, error) {
	if file.IsDir() {
		return nil, errs.NotFile
	}
	if err := d.ensureAccessToken(ctx); err != nil {
		return nil, err
	}

	var resp downloadResp
	if err := d.postAPI(ctx, "/userres/v1/get_res_download_url", map[string]any{
		"fileId":    file.GetID(),
		"requestId": "",
	}, &resp); err != nil {
		return nil, err
	}

	downloadURL := strings.TrimSpace(resp.Data.SignedURL)
	if downloadURL == "" {
		downloadURL = strings.TrimSpace(resp.Data.DownloadURL)
	}
	if downloadURL == "" {
		return nil, errors.New("empty download url")
	}
	return &model.Link{URL: downloadURL}, nil
}

func (d *GuangYaPanSkill) MakeDir(ctx context.Context, parentDir model.Obj, dirName string) error {
	if err := d.ensureAccessToken(ctx); err != nil {
		return err
	}

	name := strings.TrimSpace(dirName)
	if name == "" {
		return errors.New("dir name is empty")
	}

	parentID := parentDir.GetID()

	var out createDirResp
	if err := d.postAPI(ctx, "/userres/v1/file/create_dir", map[string]any{
		"parentId":        parentID,
		"dirName":         name,
		"failIfNameExist": true,
	}, &out); err != nil {
		return err
	}
	if strings.TrimSpace(out.Data.FileID) == "" {
		return errors.New("make dir failed: empty file id")
	}
	return nil
}

func (d *GuangYaPanSkill) Rename(ctx context.Context, srcObj model.Obj, newName string) error {
	if err := d.ensureAccessToken(ctx); err != nil {
		return err
	}

	fileID := strings.TrimSpace(srcObj.GetID())
	if fileID == "" {
		return errors.New("file id is empty")
	}
	name := strings.TrimSpace(newName)
	if name == "" {
		return errors.New("new name is empty")
	}

	var out commonResp
	return d.postAPI(ctx, "/userres/v1/file/rename", map[string]any{
		"fileId":  fileID,
		"newName": name,
	}, &out)
}

func (d *GuangYaPanSkill) Move(ctx context.Context, srcObj, dstDir model.Obj) error {
	if err := d.ensureAccessToken(ctx); err != nil {
		return err
	}

	fileID := strings.TrimSpace(srcObj.GetID())
	if fileID == "" {
		return errors.New("file id is empty")
	}
	parentID := dstDir.GetID()

	var out taskResp
	if err := d.postAPI(ctx, "/userres/v1/file/move_file", map[string]any{
		"fileIds":  []string{fileID},
		"parentId": parentID,
	}, &out); err != nil {
		return err
	}
	taskID := strings.TrimSpace(out.Data.TaskID)
	if taskID == "" {
		return errors.New("move failed: empty task id")
	}
	return d.waitTaskDone(ctx, taskID)
}

func (d *GuangYaPanSkill) Copy(ctx context.Context, srcObj, dstDir model.Obj) error {
	if err := d.ensureAccessToken(ctx); err != nil {
		return err
	}

	fileID := strings.TrimSpace(srcObj.GetID())
	if fileID == "" {
		return errors.New("file id is empty")
	}
	parentID := dstDir.GetID()

	var out taskResp
	if err := d.postAPI(ctx, "/userres/v1/file/copy_file", map[string]any{
		"fileIds":  []string{fileID},
		"parentId": parentID,
	}, &out); err != nil {
		return err
	}
	taskID := strings.TrimSpace(out.Data.TaskID)
	if taskID == "" {
		return errors.New("copy failed: empty task id")
	}
	return d.waitTaskDone(ctx, taskID)
}

func (d *GuangYaPanSkill) GetDetails(ctx context.Context) (*model.StorageDetails, error) {
	if err := d.ensureAccessToken(ctx); err != nil {
		return nil, err
	}

	var resp assetsInfoResp
	if err := d.postAPI(ctx, "/assets/v1/get_assets", map[string]any{
		"needRights":      true,
		"needTrafficData": true,
	}, &resp); err != nil {
		return nil, err
	}
	total := int64(resp.Data.TotalSpaceSize)
	used := int64(resp.Data.UsedSpaceSize)
	if total > 0 {
		return &model.StorageDetails{
			DiskUsage: model.DiskUsage{
				TotalSpace: total,
				UsedSpace:  used,
			},
		}, nil
	}
	return nil, errors.New("failed to get storage details")
}

func (d *GuangYaPanSkill) getRootFolderID(ctx context.Context) (string, error) {
	if d.rootFolderResolved {
		return d.resolvedRootFolderID, nil
	}
	if err := d.ensureAccessToken(ctx); err != nil {
		return "", err
	}
	if err := d.prepareRootFolder(ctx); err != nil {
		return "", err
	}
	return d.resolvedRootFolderID, nil
}

func (d *GuangYaPanSkill) prepareRootFolder(ctx context.Context) error {
	rootID, err := d.resolveConfiguredRootFolderID(ctx)
	if err != nil {
		return err
	}
	d.resolvedRootFolderID = rootID
	d.rootFolderResolved = true
	return nil
}

func (d *GuangYaPanSkill) resolveConfiguredRootFolderID(ctx context.Context) (string, error) {
	root := strings.TrimSpace(d.RootPath)
	if root == "" {
		return "", nil
	}
	return d.resolveFolderPath(ctx, root)
}

func (d *GuangYaPanSkill) resolveFolderPath(ctx context.Context, rootPath string) (string, error) {
	cleanPath := strings.Trim(strings.ReplaceAll(strings.TrimSpace(rootPath), "\\", "/"), "/")
	if cleanPath == "" {
		return "", nil
	}

	parentID := ""
	for _, name := range strings.Split(cleanPath, "/") {
		if name == "" {
			continue
		}
		childID, err := d.findChildFolderID(ctx, parentID, name)
		if err != nil {
			return "", err
		}
		parentID = childID
	}
	return parentID, nil
}

func (d *GuangYaPanSkill) findChildFolderID(ctx context.Context, parentID, name string) (string, error) {
	pageSize := clampPageSize(d.PageSize)

	const maxPage = 10000
	seen := 0
	seenPages := make(map[string]struct{})
	for page := 0; page < maxPage; page++ {
		var resp listResp
		body := map[string]any{
			"parentId":          parentID,
			"page":              page,
			"pageSize":          pageSize,
			"dirType":           0,
			"orderBy":           d.OrderBy,
			"sortType":          d.SortType,
			"fileTypes":         []int{},
			"resType":           0,
			"needPlayRecord":    false,
			"needSubFolderStat": true,
		}
		if err := d.postAPI(ctx, "/userres/v1/file/get_file_list", body, &resp); err != nil {
			return "", err
		}
		if len(resp.Data.List) > 0 {
			sig := pageFingerprint(resp.Data.List)
			if _, dup := seenPages[sig]; dup {
				return "", errors.New("resolve root folder path failed: pagination did not advance")
			}
			seenPages[sig] = struct{}{}
		}
		for _, item := range resp.Data.List {
			seen++
			if item.ResType == 2 && item.FileName == name {
				return item.FileID, nil
			}
		}
		if !hasNextListPage(resp.Data.HasMore, resp.Data.Total, resp.Data.PageSize, pageSize, len(resp.Data.List), seen) {
			break
		}
	}

	if parentID == "" {
		return "", fmt.Errorf("resolve root folder path failed: folder %q not found under /", name)
	}
	return "", fmt.Errorf("resolve root folder path failed: folder %q not found under parent %s", name, parentID)
}

func (d *GuangYaPanSkill) getTokens() (string, string) {
	d.tokenMu.RLock()
	defer d.tokenMu.RUnlock()
	return d.AccessToken, d.RefreshToken
}

func (d *GuangYaPanSkill) setTokens(accessToken, refreshToken string) {
	d.tokenMu.Lock()
	defer d.tokenMu.Unlock()
	d.AccessToken = accessToken
	d.RefreshToken = refreshToken
}

func (d *GuangYaPanSkill) ensureAccessToken(ctx context.Context) error {
	accessToken, refreshToken := d.getTokens()
	if strings.TrimSpace(accessToken) != "" {
		return nil
	}
	if strings.TrimSpace(refreshToken) == "" {
		return errors.New("not logged in, please re-init storage")
	}
	return d.refreshToken(ctx, "", refreshToken)
}

func (d *GuangYaPanSkill) validateToken(ctx context.Context) error {
	accessToken, _ := d.getTokens()
	var assets assetsInfoResp
	resp, err := d.apiClient.R().
		SetContext(ctx).
		SetHeader("Authorization", "Bearer "+accessToken).
		SetBody(map[string]any{"needRights": false, "needTrafficData": false}).
		Post("/assets/v1/get_assets")
	if err != nil {
		return err
	}
	var envelope apiEnvelope
	unmarshalErr := json.Unmarshal(resp.Body(), &envelope)
	if resp.StatusCode() == 401 || (resp.IsSuccess() && unmarshalErr == nil && isAuthExpiredCode(envelope.Code)) {
		return fmt.Errorf("validate token failed: %w", errAuthExpired)
	}
	if resp.IsError() {
		return fmt.Errorf("validate token failed: status=%d body=%s", resp.StatusCode(), resp.String())
	}
	if unmarshalErr != nil {
		return fmt.Errorf("validate token failed: invalid json response: %w", unmarshalErr)
	}
	if err := json.Unmarshal(resp.Body(), &assets); err != nil {
		return fmt.Errorf("validate token failed: invalid json response: %w", err)
	}
	if assets.Code != 0 {
		return fmt.Errorf("validate token failed: code=%d msg=%s", assets.Code, strings.TrimSpace(assets.Msg))
	}
	return nil
}

func (d *GuangYaPanSkill) refreshToken(ctx context.Context, failedAccessToken, failedRefreshToken string) error {
	d.refreshMu.Lock()
	defer d.refreshMu.Unlock()

	curAccess, curRefresh := d.getTokens()
	// Another goroutine already refreshed the token while we were waiting for refreshMu.
	if curAccess != "" && ((failedAccessToken != "" && curAccess != failedAccessToken) ||
		(failedRefreshToken != "" && curRefresh != failedRefreshToken)) {
		return nil
	}
	if strings.TrimSpace(curRefresh) == "" {
		return fmt.Errorf("refresh_token is empty: %w", errAuthExpired)
	}

	var out tokenResp
	resp, err := d.accountClient.R().
		SetContext(ctx).
		SetHeaders(map[string]string{
			"X-Client-Id":        d.ClientID,
			"X-SDK-Version":      skillClientVersion,
			"X-Protocol-Version": skillProtocolVersion,
			"X-Action":           skillRefreshAction,
		}).
		SetBody(map[string]any{
			"client_id":     d.ClientID,
			"grant_type":    "refresh_token",
			"refresh_token": curRefresh,
		}).
		SetResult(&out).
		SetError(&out).
		Post("/v1/auth/token")
	if err != nil {
		return err
	}
	decodeFallbackJSON(resp.Body(), &out)

	if resp.StatusCode() == 429 || resp.StatusCode() >= 500 {
		return fmt.Errorf("refresh token temporarily unavailable: status=%d body=%s", resp.StatusCode(), strings.TrimSpace(resp.String()))
	}
	oauthErr := strings.ToLower(strings.TrimSpace(out.Error))
	if resp.StatusCode() == 401 || resp.StatusCode() == 403 ||
		oauthErr == "invalid_grant" || oauthErr == "invalid_token" ||
		isAuthExpiredCode(out.Code) {
		return fmt.Errorf("refresh token failed (%s): %w", d.accountErr(out.ErrorDesc, out.Error, resp), errAuthExpired)
	}
	if resp.IsError() || out.Error != "" || strings.TrimSpace(out.AccessToken) == "" {
		return fmt.Errorf("refresh token failed: %s", d.accountErr(out.ErrorDesc, out.Error, resp))
	}

	newAccess := strings.TrimSpace(out.AccessToken)
	newRefresh := curRefresh
	if r := strings.TrimSpace(out.RefreshToken); r != "" {
		newRefresh = r
	}
	d.setTokens(newAccess, newRefresh)
	d.persist()
	return nil
}

func (d *GuangYaPanSkill) requestDeviceCode(ctx context.Context) (*deviceCodeResult, error) {
	if d.accountClient == nil {
		return nil, errors.New("account client is not initialized")
	}
	var out deviceCodeResp
	resp, err := d.accountClient.R().
		SetContext(ctx).
		SetBody(map[string]any{
			"client_id": d.ClientID,
			"scope":     "user",
			"meta": map[string]any{
				"scene":  "skill_desktop_login",
				"device": skillAgentName,
			},
		}).
		SetResult(&out).
		SetError(&out).
		Post("/v1/auth/device/code")
	if err != nil {
		return nil, err
	}
	decodeFallbackJSON(resp.Body(), &out)
	if resp.IsError() || strings.TrimSpace(out.DeviceCode) == "" {
		return nil, fmt.Errorf("request device login failed: %s", d.accountErr(out.ErrorDescription, out.Error, resp))
	}

	verificationURI := selectVerificationURI(d.authOrigin(), out.VerificationURIComplete, out.ShortURIComplete)
	if verificationURI == "" {
		return nil, errors.New("device login returned an invalid verification URI")
	}
	return &deviceCodeResult{
		DeviceCode:      strings.TrimSpace(out.DeviceCode),
		VerificationURI: verificationURI,
		ExpiresAt:       time.Now().Add(time.Duration(positiveInt(out.ExpiresIn, 300)) * time.Second).UTC(),
		Interval:        positiveInt(out.Interval, 3),
	}, nil
}

func (d *GuangYaPanSkill) pollDeviceCodeOnce(ctx context.Context, deviceCode string) (*devicePollResult, error) {
	if d.accountClient == nil {
		return nil, errors.New("account client is not initialized")
	}
	var out tokenResp
	resp, err := d.accountClient.R().
		SetContext(ctx).
		SetBody(map[string]any{
			"client_id":   d.ClientID,
			"grant_type":  "urn:ietf:params:oauth:grant-type:device_code",
			"device_code": deviceCode,
		}).
		SetResult(&out).
		SetError(&out).
		Post("/v1/auth/token")
	if err != nil {
		return nil, err
	}
	decodeFallbackJSON(resp.Body(), &out)

	switch strings.ToLower(strings.TrimSpace(out.Error)) {
	case "authorization_pending":
		return &devicePollResult{Status: devicePollPending}, nil
	case "slow_down":
		return &devicePollResult{Status: devicePollSlowDown}, nil
	case "expired_token":
		return &devicePollResult{Status: devicePollExpired}, nil
	case "access_denied":
		return &devicePollResult{Status: devicePollDenied}, nil
	}
	if resp.IsError() {
		return nil, fmt.Errorf("device login polling failed: status=%d body=%s", resp.StatusCode(), strings.TrimSpace(resp.String()))
	}
	if strings.TrimSpace(out.AccessToken) == "" || strings.TrimSpace(out.RefreshToken) == "" || strings.TrimSpace(out.Sub) == "" {
		return nil, fmt.Errorf("device login returned incomplete credentials: %s", d.accountErr(out.ErrorDesc, out.Error, resp))
	}
	return &devicePollResult{
		Status:       devicePollSucceeded,
		AccessToken:  strings.TrimSpace(out.AccessToken),
		RefreshToken: strings.TrimSpace(out.RefreshToken),
		Sub:          strings.TrimSpace(out.Sub),
	}, nil
}

func (d *GuangYaPanSkill) authOrigin() string {
	if d.accountClient != nil && strings.TrimSpace(d.accountClient.BaseURL) != "" {
		return strings.TrimSpace(d.accountClient.BaseURL)
	}
	return accountBaseURL
}

func selectVerificationURI(authBase string, candidates ...string) string {
	for _, raw := range candidates {
		if validVerificationURIForOrigin(raw, authBase) {
			return strings.TrimSpace(raw)
		}
	}
	return ""
}

func validVerificationURI(raw string) bool {
	return validVerificationURIForOrigin(raw, accountBaseURL)
}

func validVerificationURIForOrigin(raw, authBase string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return false
	}
	baseURL, err := url.Parse(strings.TrimSpace(authBase))
	if err != nil || baseURL.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, baseURL.Host)
}

func positiveInt(value, fallback int64) int {
	if value > 0 && value <= int64(^uint(0)>>1) {
		return int(value)
	}
	return int(fallback)
}

func newSkillDeviceID() string {
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte("guangyapan-drive:"+uuid.New().String())).String()
}

// Interface compliance checks
var (
	_ driver.Driver      = (*GuangYaPanSkill)(nil)
	_ driver.GetRooter   = (*GuangYaPanSkill)(nil)
	_ driver.Mkdir       = (*GuangYaPanSkill)(nil)
	_ driver.Move        = (*GuangYaPanSkill)(nil)
	_ driver.Copy        = (*GuangYaPanSkill)(nil)
	_ driver.Rename      = (*GuangYaPanSkill)(nil)
	_ driver.PutResult   = (*GuangYaPanSkill)(nil)
	_ driver.WithDetails = (*GuangYaPanSkill)(nil)
)
