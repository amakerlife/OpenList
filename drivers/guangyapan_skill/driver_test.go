package guangyapan_skill

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OpenListTeam/OpenList/v4/internal/model"
	"github.com/OpenListTeam/OpenList/v4/internal/op"
	"github.com/OpenListTeam/OpenList/v4/internal/stream"
	"github.com/gin-gonic/gin"
	"github.com/go-resty/resty/v2"
)

func TestPostAPIRefreshesOAuthTokenOnce(t *testing.T) {
	var apiCalls atomic.Int32
	var validationCalls atomic.Int32
	var refreshCalls atomic.Int32

	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/assets/v1/get_assets":
			validationCalls.Add(1)
		case "/userres/v1/file/get_file_list":
			apiCalls.Add(1)
		default:
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") == "Bearer old-access" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":110,"msg":"expired"}`))
			return
		}
		_, _ = w.Write([]byte(`{"code":0,"msg":"success","data":{"list":[]}}`))
	}))
	defer apiServer.Close()

	authServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth/token" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Action") != skillRefreshAction {
			t.Errorf("X-Action = %q, want %q", r.Header.Get("X-Action"), skillRefreshAction)
		}
		if r.Header.Get("X-SDK-Version") != skillClientVersion {
			t.Errorf("X-SDK-Version = %q, want %q", r.Header.Get("X-SDK-Version"), skillClientVersion)
		}
		refreshCalls.Add(1)
		time.Sleep(20 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"new-access","refresh_token":"new-refresh"}`))
	}))
	defer authServer.Close()

	d := &GuangYaPanSkill{Addition: Addition{
		AccessToken:  "old-access",
		RefreshToken: "old-refresh",
		ClientID:     defaultClientID,
	}}
	d.apiClient = resty.New().SetBaseURL(apiServer.URL)
	d.accountClient = resty.New().SetBaseURL(authServer.URL)

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var out listResp
			errs <- d.postAPI(context.Background(), "/userres/v1/file/get_file_list", map[string]any{"parentId": ""}, &out)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("postAPI returned error: %v", err)
		}
	}

	gotAccess, gotRefresh := d.getTokens()
	if gotAccess != "new-access" {
		t.Fatalf("access token = %q, want new-access", gotAccess)
	}
	if gotRefresh != "new-refresh" {
		t.Fatalf("refresh token = %q, want new-refresh", gotRefresh)
	}
	if got := validationCalls.Load(); got != 0 {
		t.Fatalf("validation calls = %d, want 0 (no redundant validation)", got)
	}
	if got := refreshCalls.Load(); got != 1 {
		t.Fatalf("refresh calls = %d, want 1", got)
	}
	if got := apiCalls.Load(); got < 3 {
		t.Fatalf("business API calls = %d, want >= 3", got)
	}
}

func TestPostAPIRejectsNonJSONAndAllowsCodes(t *testing.T) {
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/non-json":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html>bad gateway</html>`))
		case "/code-156":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":156,"msg":"秒传完成","data":{"taskId":"task-156"}}`))
		case "/code-145":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":145,"msg":"upload failed"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiServer.Close()

	d := &GuangYaPanSkill{Addition: Addition{
		AccessToken: "tok",
		ClientID:    defaultClientID,
	}}
	d.apiClient = resty.New().SetBaseURL(apiServer.URL)

	var out commonResp
	if err := d.postAPI(context.Background(), "/non-json", map[string]any{}, &out); err == nil {
		t.Fatal("expected error for non-JSON 200 response")
	}

	var tokenOut uploadTokenResp
	if err := d.postAPIWithAllowCodes(context.Background(), "/code-156", map[string]any{}, &tokenOut, uploadCodeInstant); err != nil {
		t.Fatalf("expected code 156 to be allowed, got: %v", err)
	}
	if tokenOut.Code != 156 || tokenOut.Data.TaskID != "task-156" {
		t.Fatalf("unexpected token response: %+v", tokenOut)
	}

	if err := d.postAPIWithAllowCodes(context.Background(), "/code-145", map[string]any{}, &out, uploadCodeVerifying); err == nil {
		t.Fatal("expected code 145 to fail when only 147 is allowed")
	}
}

func TestPollDeviceCodeOnceHTTP400States(t *testing.T) {
	var tokenErr string
	authServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/v1/auth/token" {
			http.NotFound(w, r)
			return
		}
		if tokenErr != "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(w, `{"error":%q,"error_description":"desc"}`, tokenErr)
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"acc-1","refresh_token":"ref-1","sub":"user-1"}`))
	}))
	defer authServer.Close()

	d := &GuangYaPanSkill{Addition: Addition{ClientID: defaultClientID}}
	d.accountClient = resty.NewWithClient(authServer.Client()).SetBaseURL(authServer.URL)

	cases := []struct {
		oauthErr string
		want     devicePollStatus
	}{
		{"authorization_pending", devicePollPending},
		{"slow_down", devicePollSlowDown},
		{"expired_token", devicePollExpired},
		{"access_denied", devicePollDenied},
		{"", devicePollSucceeded},
	}
	for _, tc := range cases {
		tokenErr = tc.oauthErr
		res, err := d.pollDeviceCodeOnce(context.Background(), "dc-0")
		if err != nil {
			t.Fatalf("oauthErr=%q returned err: %v", tc.oauthErr, err)
		}
		if res.Status != tc.want {
			t.Fatalf("oauthErr=%q status=%v, want %v", tc.oauthErr, res.Status, tc.want)
		}
		if tc.want == devicePollSucceeded && (res.AccessToken != "acc-1" || res.RefreshToken != "ref-1" || res.Sub != "user-1") {
			t.Fatalf("unexpected credentials: %+v", res)
		}
	}
}

func TestWebLoginFlowEndToEnd(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var authServer *httptest.Server
	authServer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/auth/device/code":
			_, _ = fmt.Fprintf(w, `{"device_code":"dc-web","verification_uri_complete":"%s/device/dc-web","expires_in":300,"interval":30}`, authServer.URL)
		case "/v1/auth/token":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"authorization_pending"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer authServer.Close()

	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/assets/v1/get_assets" && r.Header.Get("Authorization") == "Bearer web-access" {
			_, _ = w.Write([]byte(`{"code":0,"msg":"success","data":{"totalSpaceSize":1000,"usedSpaceSize":100}}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":110,"msg":"expired"}`))
	}))
	defer apiServer.Close()

	mgr := &webLoginManager{
		byID:         make(map[string]*webLoginSession),
		byEntryToken: make(map[string]*webLoginSession),
	}
	router := gin.New()
	mgr.registerRoutes(router.Group(""))

	d := &GuangYaPanSkill{Addition: Addition{
		ClientID: defaultClientID,
		DeviceID: newSkillDeviceID(),
	}}
	d.accountClient = resty.NewWithClient(authServer.Client()).SetBaseURL(authServer.URL)
	d.apiClient = resty.New().SetBaseURL(apiServer.URL)

	initialQR, err := d.requestDeviceCode(context.Background())
	if err != nil {
		t.Fatalf("requestDeviceCode failed: %v", err)
	}
	sess, err := mgr.createSession(d, initialQR)
	if err != nil {
		t.Fatalf("createSession failed: %v", err)
	}
	defer mgr.removeSession(sess.id)

	// 1. Prompt contains clickable entry link.
	promptErr := d.webLoginPrompt(sess)
	if promptErr == nil || !strings.Contains(promptErr.Error(), "/guangyapan_skill_login/entry/"+sess.entryToken) {
		t.Fatalf("unexpected webLoginPrompt: %v", promptErr)
	}

	// 2. Entry redirects and sets HttpOnly session cookie.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, webLoginRoutePrefix+"/entry/"+sess.entryToken, nil)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("entry status = %d, want 302", rec.Code)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || !cookies[0].HttpOnly {
		t.Fatalf("expected HttpOnly session cookie, got %+v", cookies)
	}
	loginLoc := rec.Header().Get("Location")

	// 3. Login page requires valid cookie.
	recNoCookie := httptest.NewRecorder()
	router.ServeHTTP(recNoCookie, httptest.NewRequest(http.MethodGet, loginLoc, nil))
	if recNoCookie.Code != http.StatusForbidden {
		t.Fatalf("login page without cookie = %d, want 403", recNoCookie.Code)
	}

	// 4. Login page renders phone tab as default with adapted asset paths.
	recPage := httptest.NewRecorder()
	reqPage := httptest.NewRequest(http.MethodGet, loginLoc, nil)
	reqPage.AddCookie(cookies[0])
	router.ServeHTTP(recPage, reqPage)
	if recPage.Code != http.StatusOK {
		t.Fatalf("login page status = %d, want 200", recPage.Code)
	}
	body := recPage.Body.String()
	if !strings.Contains(body, `data-default-tab="phone"`) || !strings.Contains(body, `assets/login-client.js`) || !strings.Contains(body, `<svg `) {
		t.Fatalf("login page missing expected elements")
	}

	// 5. Captcha callback redirects when captcha_token is present without sdk_callback prefix.
	recCap := httptest.NewRecorder()
	router.ServeHTTP(recCap, httptest.NewRequest(http.MethodGet, webLoginRoutePrefix+"/captcha-callback?captcha_token=abc", nil))
	if recCap.Code != http.StatusFound || !strings.Contains(recCap.Header().Get("Location"), "sdk_callback=1&captcha_token=abc") {
		t.Fatalf("captcha-callback redirect = %d loc=%q", recCap.Code, recCap.Header().Get("Location"))
	}

	// 6. Embedded assets are served.
	recJS := httptest.NewRecorder()
	router.ServeHTTP(recJS, httptest.NewRequest(http.MethodGet, webLoginRoutePrefix+"/assets/login-client.js", nil))
	if recJS.Code != http.StatusOK || !strings.Contains(recJS.Body.String(), `dataset.sessionBase`) {
		t.Fatalf("login-client.js status = %d or missing adapted path", recJS.Code)
	}

	// 7. Complete rejects wrong CSRF token.
	completeURL := webLoginRoutePrefix + "/session/" + sess.id + "/complete"
	badCompleteReq := httptest.NewRequest(http.MethodPost, completeURL, strings.NewReader(`{"credentials":{"access_token":"web-access","refresh_token":"web-refresh","sub":"u1"}}`))
	badCompleteReq.AddCookie(cookies[0])
	badCompleteReq.Header.Set("X-CSRF-Token", "wrong")
	recBadComplete := httptest.NewRecorder()
	router.ServeHTTP(recBadComplete, badCompleteReq)
	if recBadComplete.Code != http.StatusForbidden {
		t.Fatalf("complete with bad CSRF = %d, want 403", recBadComplete.Code)
	}

	// 8. Complete succeeds with valid cookie + CSRF, updates tokens and storage status to WORK.
	goodCompleteReq := httptest.NewRequest(http.MethodPost, completeURL, strings.NewReader(`{"credentials":{"access_token":"web-access","refresh_token":"web-refresh","sub":"u1"}}`))
	goodCompleteReq.AddCookie(cookies[0])
	goodCompleteReq.Header.Set("X-CSRF-Token", sess.csrfToken)
	recGoodComplete := httptest.NewRecorder()
	router.ServeHTTP(recGoodComplete, goodCompleteReq)
	if recGoodComplete.Code != http.StatusOK {
		t.Fatalf("complete status = %d body=%s, want 200", recGoodComplete.Code, recGoodComplete.Body.String())
	}
	gotAccess, gotRefresh := d.getTokens()
	if gotAccess != "web-access" || gotRefresh != "web-refresh" {
		t.Fatalf("tokens after web login = (%q, %q), want (web-access, web-refresh)", gotAccess, gotRefresh)
	}
	if d.GetStorage().Status != op.WORK {
		t.Fatalf("storage status = %q, want %q", d.GetStorage().Status, op.WORK)
	}

	// 9. Status reports SUCCEEDED after completion.
	recStatus := httptest.NewRecorder()
	reqStatus := httptest.NewRequest(http.MethodGet, webLoginRoutePrefix+"/session/"+sess.id+"/status", nil)
	reqStatus.AddCookie(cookies[0])
	router.ServeHTTP(recStatus, reqStatus)
	if recStatus.Code != http.StatusOK || !strings.Contains(recStatus.Body.String(), `"SUCCEEDED"`) {
		t.Fatalf("status after complete = %d body=%s", recStatus.Code, recStatus.Body.String())
	}
}

func TestValidateAndRefreshPreserveTokensOnTransientError(t *testing.T) {
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"code":503,"msg":"service unavailable"}`))
	}))
	defer apiServer.Close()

	authServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"temporarily_unavailable"}`))
	}))
	defer authServer.Close()

	d := &GuangYaPanSkill{Addition: Addition{
		AccessToken:  "keep-access",
		RefreshToken: "keep-refresh",
		ClientID:     defaultClientID,
	}}
	d.apiClient = resty.New().SetBaseURL(apiServer.URL)
	d.accountClient = resty.New().SetBaseURL(authServer.URL)

	if err := d.validateToken(context.Background()); err == nil || strings.Contains(err.Error(), errAuthExpired.Error()) {
		t.Fatalf("validateToken on 503 = %v, want non-auth-expired error", err)
	}
	if err := d.refreshToken(context.Background(), "", "keep-refresh"); err == nil || strings.Contains(err.Error(), errAuthExpired.Error()) {
		t.Fatalf("refreshToken on 503 = %v, want non-auth-expired error", err)
	}
	if d.AccessToken != "keep-access" || d.RefreshToken != "keep-refresh" {
		t.Fatalf("tokens were unexpectedly modified: access=%q refresh=%q", d.AccessToken, d.RefreshToken)
	}
}

func TestDeviceLoginHelpers(t *testing.T) {
	deviceID := newSkillDeviceID()
	if got := normalizeSkillDeviceID(deviceID); got != deviceID {
		t.Fatalf("normalized device ID = %q, want %q", got, deviceID)
	}
	if normalizeSkillDeviceID("0123456789abcdef0123456789abcdef") != "" {
		t.Fatal("accepted non-UUID device ID")
	}
	if !validVerificationURI("https://account.guangyapan.com/device/abc") {
		t.Fatal("rejected valid verification URI")
	}
	if validVerificationURI("http://account.guangyapan.com/device/abc") {
		t.Fatal("accepted non-HTTPS verification URI")
	}
	if validVerificationURI("https://evil.example.com/device/abc") {
		t.Fatal("accepted foreign-origin verification URI")
	}
	gotURI := selectVerificationURI(accountBaseURL, "https://evil.example.com/bad", "https://account.guangyapan.com/s/ok")
	if gotURI != "https://account.guangyapan.com/s/ok" {
		t.Fatalf("selectVerificationURI = %q, want fallback URI", gotURI)
	}
	svg, err := renderQRSvg("https://account.guangyapan.com/device/abc")
	if err != nil || !strings.HasPrefix(svg, "<svg ") || !strings.HasSuffix(svg, "</svg>") {
		t.Fatalf("renderQRSvg failed: err=%v svg_prefix=%q", err, svg[:min(30, len(svg))])
	}
}

func TestListPaginationAndPageSizeClamp(t *testing.T) {
	var seenPageSizes []int
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Page     int `json:"page"`
			PageSize int `json:"pageSize"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		seenPageSizes = append(seenPageSizes, req.PageSize)

		w.Header().Set("Content-Type", "application/json")
		switch req.Page {
		case 0:
			_, _ = w.Write([]byte(`{"code":0,"data":{"page":0,"pageSize":1,"hasMore":true,"list":[{"fileId":"f1","fileName":"a.txt","fileSize":10,"resType":1}]}}`))
		case 1:
			_, _ = w.Write([]byte(`{"code":0,"data":{"page":1,"pageSize":1,"hasMore":false,"list":[{"fileId":"f2","fileName":"b.txt","fileSize":20,"resType":1}]}}`))
		default:
			t.Errorf("unexpected page %d", req.Page)
		}
	}))
	defer apiServer.Close()

	d := &GuangYaPanSkill{Addition: Addition{
		AccessToken: "tok",
		PageSize:    500,
	}}
	d.apiClient = resty.New().SetBaseURL(apiServer.URL)

	objs, err := d.List(context.Background(), &model.Object{ID: ""}, model.ListArgs{})
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(objs) != 2 {
		t.Fatalf("len(objs) = %d, want 2", len(objs))
	}
	for _, ps := range seenPageSizes {
		if ps != maxPageSize {
			t.Fatalf("requested pageSize = %d, want clamped %d", ps, maxPageSize)
		}
	}
}

func TestUploadInstantZeroByteAndWaitTask(t *testing.T) {
	var taskInfoCalls atomic.Int32
	var gotCapacity int
	var gotMD5 string

	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/userres/v2/get_res_center_token":
			var req struct {
				Capacity int `json:"capacity"`
				Res      struct {
					FileSize int64  `json:"fileSize"`
					MD5      string `json:"md5"`
				} `json:"res"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			gotCapacity = req.Capacity
			gotMD5 = req.Res.MD5
			_, _ = w.Write([]byte(`{"code":156,"msg":"instant","data":{"taskId":"task-zero"}}`))
		case "/userres/v1/file/get_info_by_task_id":
			n := taskInfoCalls.Add(1)
			if n == 1 {
				_, _ = w.Write([]byte(`{"code":147,"msg":"verifying"}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"msg":"success","data":{"fileId":"file-zero","fileName":"empty.txt","fileSize":0,"resType":1}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiServer.Close()

	d := &GuangYaPanSkill{Addition: Addition{
		AccessToken: "tok",
		ClientID:    defaultClientID,
	}}
	d.apiClient = resty.New().SetBaseURL(apiServer.URL)

	fs := &stream.FileStream{
		Obj: &model.Object{
			Name: "empty.txt",
			Size: 0,
		},
		Reader: io.NopCloser(bytes.NewReader(nil)),
	}

	var lastProgress float64
	obj, err := d.Put(context.Background(), &model.Object{ID: "parent-1"}, fs, func(p float64) {
		lastProgress = p
	})
	if err != nil {
		t.Fatalf("Put zero-byte file failed: %v", err)
	}
	if gotCapacity != supportedUploadCapacity {
		t.Fatalf("capacity = %d, want %d", gotCapacity, supportedUploadCapacity)
	}
	if gotMD5 != emptyFileMD5 {
		t.Fatalf("zero-byte md5 = %q, want %q", gotMD5, emptyFileMD5)
	}
	if obj == nil || obj.GetID() != "file-zero" {
		t.Fatalf("returned obj = %+v, want ID=file-zero", obj)
	}
	if lastProgress != 100 {
		t.Fatalf("lastProgress = %v, want 100", lastProgress)
	}
	if got := taskInfoCalls.Load(); got != 2 {
		t.Fatalf("taskInfoCalls = %d, want 2 (147 then 0)", got)
	}
}

func TestWaitUploadTaskInfoFailsFastOnFatalCode(t *testing.T) {
	var calls atomic.Int32
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":145,"msg":"verify failed"}`))
	}))
	defer apiServer.Close()

	d := &GuangYaPanSkill{Addition: Addition{AccessToken: "tok"}}
	d.apiClient = resty.New().SetBaseURL(apiServer.URL)

	if _, err := d.waitUploadTaskInfo(context.Background(), "", "task-bad"); err == nil {
		t.Fatal("expected error for fatal code 145")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("calls = %d, want 1 (fail fast)", got)
	}
}

func TestUploadOSSEndpointCnameAndCallback(t *testing.T) {
	ep, cname, err := resolveAliyunOSSEndpoint(&uploadTokenData{
		BucketName:   "gy-bucket",
		FullEndPoint: "https://oss.guangyapan.com",
	})
	if err != nil || ep != "https://oss.guangyapan.com" || !cname {
		t.Fatalf("custom domain: ep=%q cname=%v err=%v", ep, cname, err)
	}

	ep, cname, err = resolveAliyunOSSEndpoint(&uploadTokenData{
		BucketName: "gy-bucket",
		EndPoint:   "oss-cn-beijing.aliyuncs.com",
	})
	if err != nil || ep != "https://gy-bucket.oss-cn-beijing.aliyuncs.com" || !cname {
		t.Fatalf("aliyuncs bucket endpoint: ep=%q cname=%v err=%v", ep, cname, err)
	}

	opts := ossCallbackOptions(&uploadTokenData{
		Callback:    "Y2FsbGJhY2s=",
		CallbackVar: "Y2FsbGJhY2t2YXI=",
	})
	if len(opts) != 2 {
		t.Fatalf("len(callback opts) = %d, want 2", len(opts))
	}
}

func TestUploadSigV4OBSAndTOS(t *testing.T) {
	var obsAuthHeaders []string
	var obsReceived []byte
	obsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		obsAuthHeaders = append(obsAuthHeaders, r.Header.Get("Authorization"))
		switch {
		case r.Method == http.MethodPost && r.URL.Query().Has("uploads"):
			_, _ = w.Write([]byte(`<InitiateMultipartUploadResult><UploadId>up-1</UploadId></InitiateMultipartUploadResult>`))
		case r.Method == http.MethodPut && r.URL.Query().Get("uploadId") == "up-1":
			obsReceived, _ = io.ReadAll(r.Body)
			w.Header().Set("ETag", `"etag-1"`)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Query().Get("uploadId") == "up-1":
			_, _ = w.Write([]byte(`<CompleteMultipartUploadResult><ETag>"final-etag"</ETag></CompleteMultipartUploadResult>`))
		default:
			http.Error(w, "unexpected request", http.StatusBadRequest)
		}
	}))
	defer obsServer.Close()

	d := &GuangYaPanSkill{}
	content := []byte("hello-obs-multipart")
	obsToken := &uploadTokenData{
		Provider:        flexInt(providerOBS),
		BucketName:      "test-bucket",
		ObjectPath:      "dir/test (1).txt",
		Region:          "cn-north-4",
		FullEndPoint:    obsServer.URL,
		AccessKeyID:     "ak",
		SecretAccessKey: "sk",
		SessionToken:    "sts",
	}
	fs := &stream.FileStream{
		Obj:    &model.Object{Name: "test (1).txt", Size: int64(len(content))},
		Reader: io.NopCloser(bytes.NewReader(content)),
	}
	if err := d.uploadToCloud(context.Background(), obsToken, fs, func(float64) {}); err != nil {
		t.Fatalf("OBS upload failed: %v", err)
	}
	if !bytes.Equal(obsReceived, content) {
		t.Fatalf("OBS received %q, want %q", obsReceived, content)
	}
	if len(obsAuthHeaders) != 3 {
		t.Fatalf("OBS request count = %d, want 3", len(obsAuthHeaders))
	}
	for _, h := range obsAuthHeaders {
		if !strings.Contains(h, "/cn-north-4/s3/aws4_request") {
			t.Fatalf("unexpected OBS SigV4 Authorization header: %q", h)
		}
	}

	var tosMethod, tosAuth string
	var tosReceived []byte
	tosServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tosMethod = r.Method
		tosAuth = r.Header.Get("Authorization")
		tosReceived, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer tosServer.Close()

	tosContent := []byte("hello-tos-single-put")
	tosToken := &uploadTokenData{
		Provider:        flexInt(providerTOS),
		BucketName:      "tos-bucket",
		ObjectPath:      "file.bin",
		Region:          "cn-beijing",
		FullEndPoint:    tosServer.URL,
		AccessKeyID:     "ak",
		SecretAccessKey: "sk",
		SessionToken:    "sts",
	}
	tosFS := &stream.FileStream{
		Obj:    &model.Object{Name: "file.bin", Size: int64(len(tosContent))},
		Reader: io.NopCloser(bytes.NewReader(tosContent)),
	}
	if err := d.uploadToCloud(context.Background(), tosToken, tosFS, func(float64) {}); err != nil {
		t.Fatalf("TOS upload failed: %v", err)
	}
	if tosMethod != http.MethodPut || !bytes.Equal(tosReceived, tosContent) {
		t.Fatalf("TOS PutObject mismatch: method=%q body=%q", tosMethod, tosReceived)
	}
	if !strings.Contains(tosAuth, "/cn-beijing/tos/aws4_request") {
		t.Fatalf("unexpected TOS SigV4 Authorization header: %q", tosAuth)
	}

	cosToken := &uploadTokenData{
		Provider:        flexInt(providerCOS),
		BucketName:      "cos-bucket",
		ObjectPath:      "file.bin",
		AccessKeyID:     "ak",
		SecretAccessKey: "sk",
		SessionToken:    "sts",
	}
	if err := d.uploadToCloud(context.Background(), cosToken, tosFS, func(float64) {}); err == nil || !strings.Contains(err.Error(), "unsupported upload provider") {
		t.Fatalf("COS upload err = %v, want unsupported upload provider", err)
	}
}

func TestCIDHasherMatches3SegmentAlgorithm(t *testing.T) {
	data := make([]byte, 100*1024)
	for i := range data {
		data[i] = byte(i*31 + 7)
	}
	c := newCIDHasher(int64(len(data)))
	for off := 0; off < len(data); {
		step := 4093
		end := min(off+step, len(data))
		if _, err := c.Write(data[off:end]); err != nil {
			t.Fatal(err)
		}
		off = end
	}
	got := strings.ToUpper(hex.EncodeToString(c.Sum(nil)))

	mid := len(data) / 3
	expectedHash := sha1.New()
	expectedHash.Write(data[0:20480])
	expectedHash.Write(data[mid : mid+20480])
	expectedHash.Write(data[len(data)-20480:])
	want := strings.ToUpper(hex.EncodeToString(expectedHash.Sum(nil)))

	if got != want {
		t.Fatalf("cid = %s, want %s", got, want)
	}
}

func TestDeviceCodeResponseShape(t *testing.T) {
	var got deviceCodeResp
	if err := json.Unmarshal([]byte(`{"device_code":"dc","verification_uri_complete":"https://account.guangyapan.com/device/dc","expires_in":300,"interval":3}`), &got); err != nil {
		t.Fatal(err)
	}
	if got.DeviceCode != "dc" || got.ExpiresIn != 300 || got.Interval != 3 {
		t.Fatalf("unexpected device response: %+v", got)
	}
}
