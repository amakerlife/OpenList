package guangyapan_skill

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/OpenListTeam/OpenList/v4/internal/conf"
	"github.com/OpenListTeam/OpenList/v4/internal/op"
	"github.com/gin-gonic/gin"
	"github.com/skip2/go-qrcode"
)

//go:embed assets/brand-logo.svg assets/local-pages.css assets/login-client.js
var webLoginAssets embed.FS

const (
	webLoginRoutePrefix = "/guangyapan_skill_login"
	skillLoginProjectID = "356jld6jjlbjvygi5v9"
	webSessionTTL       = 30 * time.Minute
	webSessionGraceTTL  = 2 * time.Minute
	userAgreementURL    = "https://app.guangyapan.com/pan/policy/user-agreement"
	privacyPolicyURL    = "https://app.guangyapan.com/pan/policy/privacy"
)

type webLoginSession struct {
	mu sync.Mutex

	id            string
	entryToken    string
	cookieName    string
	cookieValue   string
	csrfToken     string
	driver        *GuangYaPanSkill
	authBaseURL   string
	clientID      string
	deviceID      string
	createdAt     time.Time
	sessionExpiry time.Time

	state       string // WAITING | SUCCEEDED | CANCELLED | FAILED | EXPIRED
	message     string
	qrSVG       string
	qrVersion   int
	qrExpiresAt time.Time
	deviceCode  string
	qrInterval  time.Duration
	pollCancel  context.CancelFunc
	closed      bool
}

type webLoginManager struct {
	mu           sync.Mutex
	byID         map[string]*webLoginSession
	byEntryToken map[string]*webLoginSession
}

var defaultWebLoginManager = &webLoginManager{
	byID:         make(map[string]*webLoginSession),
	byEntryToken: make(map[string]*webLoginSession),
}

func webLoginBasePath() string {
	var prefix string
	if conf.URL != nil {
		prefix = strings.TrimRight(conf.URL.Path, "/")
	}
	return prefix + webLoginRoutePrefix
}

func RegisterWebLoginRoutes(g *gin.RouterGroup) {
	defaultWebLoginManager.registerRoutes(g)
}

func (m *webLoginManager) registerRoutes(g *gin.RouterGroup) {
	grp := g.Group(webLoginRoutePrefix)
	grp.GET("/captcha-callback", m.handleCaptchaCallback)
	grp.GET("/entry/:entryToken", m.handleEntry)
	grp.GET("/login/:sessionID", m.handleLoginPage)
	grp.GET("/assets/login-client.js", m.handleAsset("assets/login-client.js", "text/javascript; charset=utf-8"))
	grp.GET("/assets/local-pages.css", m.handleAsset("assets/local-pages.css", "text/css; charset=utf-8"))
	grp.GET("/assets/brand-logo.svg", m.handleAsset("assets/brand-logo.svg", "image/svg+xml"))
	grp.GET("/session/:sessionID/status", m.handleStatus)
	grp.POST("/session/:sessionID/presence", m.handlePresence)
	grp.POST("/session/:sessionID/refresh-qr", m.handleRefreshQR)
	grp.POST("/session/:sessionID/complete", m.handleComplete)
}

func (m *webLoginManager) createSession(d *GuangYaPanSkill, initialQR *deviceCodeResult) (*webLoginSession, error) {
	now := time.Now()
	id, err := randomURLToken(24)
	if err != nil {
		return nil, err
	}
	entryToken, err := randomURLToken(32)
	if err != nil {
		return nil, err
	}
	cookieSuffix, err := randomHex(12)
	if err != nil {
		return nil, err
	}
	cookieValue, err := randomURLToken(32)
	if err != nil {
		return nil, err
	}
	csrfToken, err := randomURLToken(32)
	if err != nil {
		return nil, err
	}

	s := &webLoginSession{
		id:            id,
		entryToken:    entryToken,
		cookieName:    "gy_login_session_" + cookieSuffix,
		cookieValue:   cookieValue,
		csrfToken:     csrfToken,
		driver:        d,
		authBaseURL:   d.authOrigin(),
		clientID:      d.ClientID,
		deviceID:      d.DeviceID,
		createdAt:     now,
		sessionExpiry: now.Add(webSessionTTL),
		state:         "WAITING",
		message:       "等待登录",
		qrVersion:     1,
	}

	if initialQR != nil {
		if svg, err := renderQRSvg(initialQR.VerificationURI); err == nil {
			s.qrSVG = svg
			s.qrExpiresAt = initialQR.ExpiresAt
			s.deviceCode = initialQR.DeviceCode
			s.qrInterval = time.Duration(initialQR.Interval) * time.Second
		}
	}

	m.mu.Lock()
	m.cleanupLocked(now)
	m.byID[s.id] = s
	m.byEntryToken[s.entryToken] = s
	m.mu.Unlock()

	if s.deviceCode != "" {
		s.startQRPolling()
	}
	return s, nil
}

func (m *webLoginManager) removeSession(sessionID string) {
	if sessionID == "" {
		return
	}
	m.mu.Lock()
	s, ok := m.byID[sessionID]
	if ok {
		delete(m.byID, s.id)
		delete(m.byEntryToken, s.entryToken)
	}
	m.mu.Unlock()
	if ok {
		s.close()
	}
}

func (m *webLoginManager) getByEntry(entryToken string) *webLoginSession {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)
	return m.byEntryToken[entryToken]
}

func (m *webLoginManager) getByID(sessionID string) *webLoginSession {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)
	return m.byID[sessionID]
}

func (m *webLoginManager) cleanupLocked(now time.Time) {
	for id, s := range m.byID {
		s.mu.Lock()
		expired := now.After(s.sessionExpiry)
		s.mu.Unlock()
		if expired {
			delete(m.byID, id)
			delete(m.byEntryToken, s.entryToken)
			s.close()
		}
	}
}

func (s *webLoginSession) close() {
	s.mu.Lock()
	s.closed = true
	cancel := s.pollCancel
	s.pollCancel = nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *webLoginSession) hasValidCookie(c *gin.Context) bool {
	val, err := c.Cookie(s.cookieName)
	if err != nil || val == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(val), []byte(s.cookieValue)) == 1
}

func (s *webLoginSession) hasValidCSRF(token string) bool {
	if token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(s.csrfToken)) == 1
}

func (s *webLoginSession) startQRPolling() {
	s.mu.Lock()
	if s.closed || s.state == "SUCCEEDED" || s.deviceCode == "" {
		s.mu.Unlock()
		return
	}
	if s.pollCancel != nil {
		s.pollCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.pollCancel = cancel
	deviceCode := s.deviceCode
	deadline := s.qrExpiresAt
	interval := s.qrInterval
	if interval < time.Second {
		interval = 3 * time.Second
	}
	s.mu.Unlock()

	go func() {
		defer cancel()
		for {
			remain := time.Until(deadline)
			if remain <= 0 {
				s.mu.Lock()
				if !s.closed && s.state == "WAITING" && s.deviceCode == deviceCode {
					s.state = "EXPIRED"
					s.message = "二维码已过期，请刷新二维码"
				}
				s.mu.Unlock()
				return
			}
			wait := min(interval, remain)
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}

			res, err := s.driver.pollDeviceCodeOnce(ctx, deviceCode)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				// Retry transient network/server errors until QR deadline.
				continue
			}
			switch res.Status {
			case devicePollPending:
				continue
			case devicePollSlowDown:
				interval += 5 * time.Second
				continue
			case devicePollExpired:
				s.mu.Lock()
				if !s.closed && s.state == "WAITING" && s.deviceCode == deviceCode {
					s.state = "EXPIRED"
					s.message = "二维码已过期，请刷新二维码"
				}
				s.mu.Unlock()
				return
			case devicePollDenied:
				s.mu.Lock()
				if !s.closed && s.state == "WAITING" && s.deviceCode == deviceCode {
					s.state = "CANCELLED"
					s.message = "已取消登录"
				}
				s.mu.Unlock()
				return
			case devicePollSucceeded:
				if err := s.completeLogin(ctx, res.AccessToken, res.RefreshToken, res.Sub); err != nil {
					s.mu.Lock()
					if !s.closed && s.state != "SUCCEEDED" {
						s.state = "FAILED"
						s.message = err.Error()
					}
					s.mu.Unlock()
				}
				return
			}
		}
	}()
}

func (s *webLoginSession) refreshQR(ctx context.Context) (qrSnapshot, error) {
	s.mu.Lock()
	if s.closed || s.state == "SUCCEEDED" {
		s.mu.Unlock()
		return qrSnapshot{}, errors.New("登录已经结束")
	}
	s.mu.Unlock()

	dc, err := s.driver.requestDeviceCode(ctx)
	if err != nil {
		return qrSnapshot{}, err
	}
	svg, err := renderQRSvg(dc.VerificationURI)
	if err != nil {
		return qrSnapshot{}, err
	}

	s.mu.Lock()
	if s.closed || s.state == "SUCCEEDED" {
		s.mu.Unlock()
		return qrSnapshot{}, errors.New("登录已经结束")
	}
	s.qrSVG = svg
	s.qrExpiresAt = dc.ExpiresAt
	s.deviceCode = dc.DeviceCode
	s.qrInterval = time.Duration(dc.Interval) * time.Second
	s.qrVersion++
	s.state = "WAITING"
	s.message = "等待登录"
	if newExp := time.Now().Add(webSessionTTL); newExp.After(s.sessionExpiry) {
		s.sessionExpiry = newExp
	}
	snap := qrSnapshot{
		Version:   s.qrVersion,
		QRSvg:     s.qrSVG,
		ExpiresAt: s.qrExpiresAt.UTC().Format(time.RFC3339),
	}
	s.mu.Unlock()

	s.startQRPolling()
	return snap, nil
}

func (s *webLoginSession) completeLogin(ctx context.Context, accessToken, refreshToken, sub string) error {
	accessToken = strings.TrimSpace(accessToken)
	refreshToken = strings.TrimSpace(refreshToken)
	sub = strings.TrimSpace(sub)
	if accessToken == "" || refreshToken == "" || sub == "" {
		return errors.New("账号登录结果缺少凭据")
	}

	s.mu.Lock()
	if s.state == "SUCCEEDED" {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()

	if err := s.driver.finishWebLogin(ctx, accessToken, refreshToken); err != nil {
		return err
	}

	s.mu.Lock()
	s.state = "SUCCEEDED"
	s.message = "登录成功"
	s.sessionExpiry = time.Now().Add(webSessionGraceTTL)
	cancel := s.pollCancel
	s.pollCancel = nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return nil
}

type qrSnapshot struct {
	Version   int    `json:"version"`
	QRSvg     string `json:"qr_svg"`
	ExpiresAt string `json:"expires_at"`
}

func (m *webLoginManager) setSecurityHeaders(c *gin.Context, authBaseURL string) {
	origin := safeOrigin(authBaseURL)
	connectSrc := "'self'"
	if origin != "" {
		connectSrc += " " + origin
	}
	csp := strings.Join([]string{
		"default-src 'none'",
		"style-src 'self'",
		"script-src 'self'",
		"connect-src " + connectSrc,
		"frame-src 'self' https:",
		"img-src 'self' data:",
		"form-action 'none'",
		"base-uri 'none'",
		"frame-ancestors 'none'",
	}, "; ")
	c.Header("Cache-Control", "no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Referrer-Policy", "no-referrer")
	c.Header("Content-Security-Policy", csp)
}

func (m *webLoginManager) handleCaptchaCallback(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Referrer-Policy", "no-referrer")
	c.Header("Content-Security-Policy", "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'")

	q := c.Request.URL.Query()
	raw := c.Request.URL.RawQuery
	if q.Has("captcha_token") && !strings.HasPrefix(raw, "sdk_callback=") {
		target := webLoginBasePath() + "/captcha-callback?sdk_callback=1&" + raw
		c.Redirect(http.StatusFound, target)
		return
	}
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>安全验证完成</title></html>`))
}

func (m *webLoginManager) handleEntry(c *gin.Context) {
	m.setSecurityHeaders(c, accountBaseURL)
	s := m.getByEntry(c.Param("entryToken"))
	if s == nil {
		c.String(http.StatusNotFound, "登录链接已过期或无效，请回到 OpenList 重新保存存储以生成新链接")
		return
	}
	basePath := webLoginBasePath()
	c.SetSameSite(http.SameSiteStrictMode)
	c.SetCookie(s.cookieName, s.cookieValue, 3600, basePath, "", false, true)
	c.Redirect(http.StatusFound, basePath+"/login/"+s.id)
}

func (m *webLoginManager) handleAsset(assetPath, contentType string) gin.HandlerFunc {
	return func(c *gin.Context) {
		m.setSecurityHeaders(c, accountBaseURL)
		data, err := webLoginAssets.ReadFile(assetPath)
		if err != nil {
			c.String(http.StatusNotFound, "Not found")
			return
		}
		c.Data(http.StatusOK, contentType, data)
	}
}

func (m *webLoginManager) handleLoginPage(c *gin.Context) {
	s := m.getByID(c.Param("sessionID"))
	if s == nil {
		m.setSecurityHeaders(c, accountBaseURL)
		c.String(http.StatusNotFound, "登录会话已过期或无效，请回到 OpenList 重新保存存储以生成新链接")
		return
	}
	m.setSecurityHeaders(c, s.authBaseURL)
	if !s.hasValidCookie(c) {
		c.String(http.StatusForbidden, "禁止访问，请从 OpenList 中的登录入口链接打开此页面")
		return
	}

	pageID, err := randomURLToken(24)
	if err != nil {
		c.String(http.StatusInternalServerError, "Internal error")
		return
	}

	s.mu.Lock()
	qrSVG := s.qrSVG
	qrVersion := s.qrVersion
	expiresAt := ""
	if !s.qrExpiresAt.IsZero() {
		expiresAt = s.qrExpiresAt.UTC().Format(time.RFC3339)
	}
	authBase := s.authBaseURL
	clientID := s.clientID
	deviceID := s.deviceID
	csrfToken := s.csrfToken
	sessionID := s.id
	s.mu.Unlock()

	basePath := webLoginBasePath()
	sessionBase := basePath + "/session/" + sessionID
	clientHeadersJSON, _ := json.Marshal(webLoginClientHeaders(deviceID))

	pageHTML := renderLoginPageHTML(loginPageParams{
		BasePath:          basePath,
		SessionBase:       sessionBase,
		DefaultTab:        "phone",
		ExpiresAt:         expiresAt,
		QRSvg:             qrSVG,
		QRVersion:         qrVersion,
		AuthBaseURL:       authBase,
		ClientID:          clientID,
		ProjectID:         skillLoginProjectID,
		AgentName:         skillAgentName,
		ClientHeadersJSON: string(clientHeadersJSON),
		CSRFToken:         csrfToken,
		PageID:            pageID,
	})
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(pageHTML))
}

func (m *webLoginManager) handleStatus(c *gin.Context) {
	s := m.getByID(c.Param("sessionID"))
	if s == nil {
		m.setSecurityHeaders(c, accountBaseURL)
		c.JSON(http.StatusNotFound, gin.H{"state": "EXPIRED", "message": "登录会话已过期"})
		return
	}
	m.setSecurityHeaders(c, s.authBaseURL)
	if !s.hasValidCookie(c) {
		c.JSON(http.StatusForbidden, gin.H{"code": "FORBIDDEN"})
		return
	}

	s.mu.Lock()
	state := s.state
	message := s.message
	qrVersion := s.qrVersion
	var qr *qrSnapshot
	if (state == "WAITING" || state == "EXPIRED") && s.qrSVG != "" && c.GetHeader("x-qr-version") != strconv.Itoa(qrVersion) {
		qr = &qrSnapshot{
			Version:   qrVersion,
			QRSvg:     s.qrSVG,
			ExpiresAt: s.qrExpiresAt.UTC().Format(time.RFC3339),
		}
	}
	s.mu.Unlock()

	resp := gin.H{
		"state":   state,
		"message": message,
	}
	if state == "WAITING" || state == "EXPIRED" {
		resp["qr_version"] = qrVersion
		if qr != nil {
			resp["qr"] = qr
		}
	}
	c.JSON(http.StatusOK, resp)
}

func (m *webLoginManager) handlePresence(c *gin.Context) {
	s := m.getByID(c.Param("sessionID"))
	if s == nil {
		m.setSecurityHeaders(c, accountBaseURL)
		c.JSON(http.StatusNotFound, gin.H{"code": "NOT_FOUND"})
		return
	}
	m.setSecurityHeaders(c, s.authBaseURL)
	if !s.hasValidCookie(c) || !isSameOriginRequest(c) {
		c.JSON(http.StatusForbidden, gin.H{"code": "FORBIDDEN"})
		return
	}
	var payload struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, 4096)).Decode(&payload); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"code": "INVALID_REQUEST"})
		return
	}
	if !s.hasValidCSRF(payload.CSRFToken) {
		c.JSON(http.StatusForbidden, gin.H{"code": "FORBIDDEN"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"code": "OK"})
}

func (m *webLoginManager) handleRefreshQR(c *gin.Context) {
	s := m.getByID(c.Param("sessionID"))
	if s == nil {
		m.setSecurityHeaders(c, accountBaseURL)
		c.JSON(http.StatusNotFound, gin.H{"code": "NOT_FOUND"})
		return
	}
	m.setSecurityHeaders(c, s.authBaseURL)
	if !s.hasValidCookie(c) || !isSameOriginRequest(c) || !s.hasValidCSRF(c.GetHeader("x-csrf-token")) {
		c.JSON(http.StatusForbidden, gin.H{"code": "FORBIDDEN"})
		return
	}
	snap, err := s.refreshQR(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"code": "QR_REFRESH_FAILED", "message": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"code": "OK", "data": snap})
}

func (m *webLoginManager) handleComplete(c *gin.Context) {
	s := m.getByID(c.Param("sessionID"))
	if s == nil {
		m.setSecurityHeaders(c, accountBaseURL)
		c.JSON(http.StatusNotFound, gin.H{"code": "NOT_FOUND"})
		return
	}
	m.setSecurityHeaders(c, s.authBaseURL)
	if !s.hasValidCookie(c) || !isSameOriginRequest(c) || !s.hasValidCSRF(c.GetHeader("x-csrf-token")) {
		c.JSON(http.StatusForbidden, gin.H{"code": "FORBIDDEN"})
		return
	}

	var payload struct {
		Credentials struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
			Sub          string `json:"sub"`
		} `json:"credentials"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, 16*1024)).Decode(&payload); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"code": "INVALID_REQUEST"})
		return
	}
	if err := s.completeLogin(c.Request.Context(), payload.Credentials.AccessToken, payload.Credentials.RefreshToken, payload.Credentials.Sub); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"code": "LOGIN_COMPLETION_FAILED", "message": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"code": "OK"})
}

func (d *GuangYaPanSkill) finishWebLogin(ctx context.Context, accessToken, refreshToken string) error {
	oldAccess, oldRefresh := d.getTokens()
	d.setTokens(accessToken, refreshToken)
	if err := d.validateToken(ctx); err != nil {
		d.setTokens(oldAccess, oldRefresh)
		return err
	}
	// Persist credentials immediately so a misconfigured root_path does not require re-login.
	d.persist()

	if err := d.prepareRootFolder(ctx); err != nil {
		d.GetStorage().SetStatus(err.Error())
		d.persist()
		return nil
	}
	d.GetStorage().SetStatus(op.WORK)
	d.persist()
	return nil
}

func (d *GuangYaPanSkill) webLoginPrompt(s *webLoginSession) error {
	entryURL := webLoginBasePath() + "/entry/" + s.entryToken
	expires := s.sessionExpiry.UTC().Format("2006-01-02 15:04:05 UTC")
	return fmt.Errorf(
		`请点击打开光鸭登录页（支持手机号验证码 / 扫码登录）：<br><a href="%s" target="_blank" rel="noopener noreferrer">打开光鸭登录页</a><br>登录完成后将自动保存凭据并启用存储，刷新页面即可（链接有效期至 %s）。`,
		html.EscapeString(entryURL),
		expires,
	)
}

func webLoginClientHeaders(deviceID string) map[string]string {
	h := map[string]string{
		"User-Agent":         skillUserAgent,
		"x-device-name":      skillAgentName,
		"x-device-model":     skillAgentName,
		"x-platform-version": skillPlatformVersion,
		"dt":                 skillPlatformVersion,
		"av":                 skillVersion,
		"vc":                 skillVersionCode,
	}
	if deviceID != "" {
		h["did"] = deviceID
		h["x-device-id"] = deviceID
	}
	return h
}

func isSameOriginRequest(c *gin.Context) bool {
	origin := strings.TrimSpace(c.GetHeader("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, c.Request.Host) {
		return true
	}
	if fwdHost := strings.TrimSpace(strings.Split(c.GetHeader("X-Forwarded-Host"), ",")[0]); fwdHost != "" {
		if strings.EqualFold(u.Host, fwdHost) {
			return true
		}
	}
	return false
}

func safeOrigin(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func randomURLToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func renderQRSvg(content string) (string, error) {
	qr, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		return "", err
	}
	qr.DisableBorder = false
	bm := qr.Bitmap()
	size := len(bm)
	if size == 0 {
		return "", errors.New("empty QR bitmap")
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="240" height="240" shape-rendering="crispEdges"><rect width="100%%" height="100%%" fill="#ffffff"/><path fill="#000000" d="`, size, size)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if bm[y][x] {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x, y)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String(), nil
}

type loginPageParams struct {
	BasePath          string
	SessionBase       string
	DefaultTab        string
	ExpiresAt         string
	QRSvg             string
	QRVersion         int
	AuthBaseURL       string
	ClientID          string
	ProjectID         string
	AgentName         string
	ClientHeadersJSON string
	CSRFToken         string
	PageID            string
}

func renderLoginPageHTML(p loginPageParams) string {
	e := html.EscapeString
	agentHTML := e(p.AgentName)
	phoneActive := p.DefaultTab == "phone"

	qrTabClass, qrSelected, qrPanelHidden := "tab", "false", " hidden"
	phoneTabClass, phoneSelected, phonePanelHidden := "tab active", "true", ""
	if !phoneActive {
		qrTabClass, qrSelected, qrPanelHidden = "tab active", "true", ""
		phoneTabClass, phoneSelected, phonePanelHidden = "tab", "false", " hidden"
	}

	return fmt.Sprintf(`<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>登录光鸭</title>
  <link rel="stylesheet" href="%s/assets/local-pages.css">
</head>
<body class="local-page login-page">
<main class="surface login-shell" data-login-root data-base-path="%s" data-session-base="%s" data-default-tab="%s" data-agent-name="%s" data-client-headers="%s" data-auth-origin="%s" data-client-id="%s" data-project-id="%s" data-csrf-token="%s" data-page-id="%s" data-qr-version="%d">
  <div class="brand"><img src="%s/assets/brand-logo.svg" alt=""><span>光鸭云盘</span></div>
  <h1>欢迎登录光鸭云盘</h1>
  <div id="login-form">
  <p class="panel-intro login-agent">本次登录将授权 <strong>%s</strong> 使用光鸭云盘</p>
  <div class="tabs" role="tablist">
    <button class="%s" role="tab" aria-selected="%s" data-tab="phone">手机号登录</button>
    <button class="%s" role="tab" aria-selected="%s" data-tab="qr">扫码登录</button>
  </div>
  <section class="panel" data-panel="phone"%s>
    <label class="field"><span class="sr-only">手机号</span><input id="phone" type="tel" inputmode="numeric" autocomplete="tel-national" maxlength="11" placeholder="手机号码"></label>
    <label class="field"><span class="sr-only">短信验证码</span><span class="code-row"><input id="code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="8" placeholder="短信验证码"><button id="send-code" class="button" type="button" disabled>获取验证码</button></span></label>
    <p id="phone-error" class="error" aria-live="polite"></p>
    <button id="phone-login" class="button primary" type="button" disabled>登录</button>
  </section>
  <section class="panel" data-panel="qr"%s>
    <p class="panel-intro">请使用光鸭 App 的扫一扫，扫码并确认登录</p>
    <div class="qr-frame"><div id="login-qr" class="qr">%s</div></div>
    <button id="refresh-qr" class="button button-secondary qr-refresh" type="button">刷新二维码</button>
    <p id="qr-status" class="status" aria-live="polite"></p>
  </section>
  </div>
  <p id="status" class="status" aria-live="polite"></p>
  <section id="login-result" class="login-result" aria-live="polite" hidden>
    <h2 id="login-result-title">登录成功</h2>
    <p id="login-result-message">已完成登录，请回到 %s 继续使用光鸭云盘。本页可直接关闭。</p>
    <p id="close-status" class="muted">页面将在 <strong id="close-countdown">15</strong> 秒后尝试自动关闭。</p>
    <button id="close-page" class="button close-page" type="button">立即关闭</button>
  </section>
  <p class="login-protocol">登录即视为授权 %s 调用、搜索、管理您的光鸭云盘<br>登录表示您已阅读并同意<a href="%s" target="_blank" rel="noopener noreferrer">《用户协议》</a>和<a href="%s" target="_blank" rel="noopener noreferrer">《隐私政策》</a></p>
  <small class="page-note">由 OpenList 提供的光鸭登录页<span id="qr-expiry-note"><br>二维码有效期至 <span id="qr-expires-at" data-expires-at="%s"></span></span></small>
</main>
<script src="%s/assets/login-client.js" defer></script>
</body>
</html>`,
		e(p.BasePath),
		e(p.BasePath), e(p.SessionBase), e(p.DefaultTab), e(p.AgentName), e(p.ClientHeadersJSON), e(p.AuthBaseURL), e(p.ClientID), e(p.ProjectID), e(p.CSRFToken), e(p.PageID), p.QRVersion,
		e(p.BasePath),
		agentHTML,
		phoneTabClass, phoneSelected,
		qrTabClass, qrSelected,
		phonePanelHidden,
		qrPanelHidden, p.QRSvg,
		agentHTML,
		agentHTML, e(userAgreementURL), e(privacyPolicyURL),
		e(p.ExpiresAt),
		e(p.BasePath),
	)
}
