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
	"github.com/OpenListTeam/OpenList/v4/internal/stream"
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

	// Run two concurrent requests to verify single refresh and zero data race.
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

func TestPollDeviceLoginHTTP400States(t *testing.T) {
	var tokenErr string
	var deviceCodeCalls atomic.Int32

	var authServer *httptest.Server
	authServer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/auth/device/code":
			n := deviceCodeCalls.Add(1)
			_, _ = fmt.Fprintf(w, `{"device_code":"dc-%d","verification_uri_complete":"%s/device/dc-%d","expires_in":300,"interval":3}`, n, authServer.URL, n)
		case "/v1/auth/token":
			if tokenErr != "" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = fmt.Fprintf(w, `{"error":%q,"error_description":"desc"}`, tokenErr)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"acc-1","refresh_token":"ref-1","sub":"user-1"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer authServer.Close()

	newDriver := func() *GuangYaPanSkill {
		d := &GuangYaPanSkill{Addition: Addition{
			ClientID:        defaultClientID,
			DeviceCode:      "dc-0",
			VerificationURI: authServer.URL + "/device/dc-0",
			DeviceExpiresAt: "2099-01-01T00:00:00Z",
			DeviceInterval:  3,
		}}
		d.accountClient = resty.NewWithClient(authServer.Client()).SetBaseURL(authServer.URL)
		return d
	}

	// 1. authorization_pending (HTTP 400) keeps device code and returns QR prompt.
	tokenErr = "authorization_pending"
	d := newDriver()
	err := d.pollDeviceLogin(context.Background())
	if err == nil || !strings.Contains(err.Error(), "data:image/png;base64,") || !strings.Contains(err.Error(), "二维码尚未确认") {
		t.Fatalf("authorization_pending err = %v, want QR prompt", err)
	}
	if d.DeviceCode != "dc-0" {
		t.Fatalf("DeviceCode = %q, want dc-0 preserved", d.DeviceCode)
	}

	// 2. slow_down (HTTP 400) increments DeviceInterval by 5 and returns QR prompt.
	tokenErr = "slow_down"
	d = newDriver()
	err = d.pollDeviceLogin(context.Background())
	if err == nil || !strings.Contains(err.Error(), "data:image/png;base64,") {
		t.Fatalf("slow_down err = %v, want QR prompt", err)
	}
	if d.DeviceInterval != 8 {
		t.Fatalf("DeviceInterval = %d, want 8", d.DeviceInterval)
	}

	// 3. expired_token (HTTP 400) clears old code and starts a fresh device login.
	tokenErr = "expired_token"
	d = newDriver()
	err = d.pollDeviceLogin(context.Background())
	if err == nil || !strings.Contains(err.Error(), "data:image/png;base64,") {
		t.Fatalf("expired_token err = %v, want refreshed QR prompt", err)
	}
	if d.DeviceCode != "dc-1" {
		t.Fatalf("DeviceCode = %q, want dc-1", d.DeviceCode)
	}

	// 4. access_denied (HTTP 400) clears device login state and returns cancel error.
	tokenErr = "access_denied"
	d = newDriver()
	err = d.pollDeviceLogin(context.Background())
	if err == nil || !strings.Contains(err.Error(), "取消") {
		t.Fatalf("access_denied err = %v, want cancel message", err)
	}
	if d.DeviceCode != "" || d.VerificationURI != "" {
		t.Fatalf("expected device login state cleared, got code=%q uri=%q", d.DeviceCode, d.VerificationURI)
	}

	// 5. HTTP 200 succeeds and clears device login state.
	tokenErr = ""
	d = newDriver()
	if err := d.pollDeviceLogin(context.Background()); err != nil {
		t.Fatalf("pollDeviceLogin succeeded path err = %v", err)
	}
	if d.AccessToken != "acc-1" || d.RefreshToken != "ref-1" || d.DeviceCode != "" {
		t.Fatalf("unexpected driver state after login: access=%q refresh=%q dc=%q", d.AccessToken, d.RefreshToken, d.DeviceCode)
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
	// Falls back to short_uri_complete when verification_uri_complete has invalid origin.
	gotURI := selectVerificationURI(accountBaseURL, "https://evil.example.com/bad", "https://account.guangyapan.com/s/ok")
	if gotURI != "https://account.guangyapan.com/s/ok" {
		t.Fatalf("selectVerificationURI = %q, want fallback URI", gotURI)
	}

	d := &GuangYaPanSkill{Addition: Addition{
		VerificationURI: "https://account.guangyapan.com/device/abc",
		DeviceExpiresAt: "2099-01-01T00:00:00Z",
	}}
	err := d.deviceLoginPrompt("scan")
	if err == nil || !strings.Contains(err.Error(), "data:image/png;base64,") {
		t.Fatalf("device prompt = %v, want embedded PNG", err)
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
		PageSize:    500, // exceeds API limit of 100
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
	// 1. OBS (provider=3) multipart upload via SigV4 service=s3.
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

	// 2. TOS (provider=4) small file (<5 MiB) uses single PutObject with SigV4 service=tos.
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

	// 3. Unsupported provider (COS=2) fails cleanly.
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
	// Test >= 3*20480 bytes (e.g. 100 KiB)
	data := make([]byte, 100*1024)
	for i := range data {
		data[i] = byte(i*31 + 7)
	}
	c := newCIDHasher(int64(len(data)))
	// Write in irregular chunks to test boundary slicing.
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
