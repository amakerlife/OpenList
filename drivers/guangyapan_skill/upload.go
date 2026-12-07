package guangyapan_skill

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/OpenListTeam/OpenList/v4/drivers/base"
	"github.com/OpenListTeam/OpenList/v4/internal/driver"
	"github.com/OpenListTeam/OpenList/v4/internal/model"
	streamPkg "github.com/OpenListTeam/OpenList/v4/internal/stream"
	"github.com/OpenListTeam/OpenList/v4/pkg/utils"
	hash_extend "github.com/OpenListTeam/OpenList/v4/pkg/utils/hash"
	"github.com/aliyun/aliyun-oss-go-sdk/oss"
	"github.com/avast/retry-go"
)

const (
	// Upload provider capacity bitmask (aligned with @guangyapan/upload-sdk-node-multioss).
	capacityOSS = 2  // provider 1: Aliyun OSS
	capacityCOS = 4  // provider 2: Tencent COS (not enabled without COS signer)
	capacityOBS = 8  // provider 3: Huawei OBS (SigV4 s3)
	capacityTOS = 16 // provider 4: Volces TOS (SigV4 tos)

	// Advertise only the providers this driver implements.
	supportedUploadCapacity = capacityOSS | capacityOBS | capacityTOS

	providerDefault = 0
	providerOSS     = 1
	providerCOS     = 2
	providerOBS     = 3
	providerTOS     = 4

	uploadCodeInstant   = 156
	uploadCodeVerifying = 147

	flashHashThreshold = int64(1 * 1024 * 1024) // 1 MiB
	emptyFileMD5       = "d41d8cd98f00b204e9800998ecf8427e"

	minPartSize     = int64(100 * 1024)      // 100 KiB
	tosMinPartSize  = int64(5 * 1024 * 1024) // 5 MiB (also single-Put threshold for TOS)
	maxPartSize     = int64(5 * 1024 * 1024 * 1024)
	ossMaxPartCount = 5000
	s3MaxPartCount  = 10000
)

var obsRegionPattern = regexp.MustCompile(`(?i)\.obs\.([^.]+)\.`)

type uploadHashes struct {
	MD5  string
	GCID string
	CID  string
}

func (d *GuangYaPanSkill) Put(ctx context.Context, dstDir model.Obj, file model.FileStreamer, up driver.UpdateProgress) (model.Obj, error) {
	if err := d.ensureAccessToken(ctx); err != nil {
		return nil, err
	}
	if file == nil {
		return nil, errors.New("file is nil")
	}
	size := file.GetSize()
	if size < 0 {
		return nil, errors.New("invalid file size")
	}
	name := strings.TrimSpace(file.GetName())
	if name == "" {
		return nil, errors.New("file name is empty")
	}

	parentID := dstDir.GetID()

	hashes, err := d.computeUploadHashes(file, up)
	if err != nil {
		return nil, err
	}

	token, code, err := d.getUploadToken(ctx, parentID, name, size, hashes)
	if err != nil {
		return nil, err
	}
	taskID := strings.TrimSpace(token.TaskID)

	// Zero-byte files and instant-upload hits return code 156.
	if code == uploadCodeInstant || token.AlreadyDone {
		if inline := token.inlineFile(); inline != nil {
			up(100)
			return fileItemToObj(parentID, inline), nil
		}
		if taskID == "" {
			return nil, errors.New("instant upload returned empty task id")
		}
		obj, err := d.waitUploadTaskInfo(ctx, parentID, taskID)
		if err != nil {
			return nil, err
		}
		up(100)
		return obj, nil
	}
	if size == 0 {
		return nil, errors.New("zero-byte upload did not complete via instant upload")
	}

	// For >= 1 MiB files with gcid+cid, check flash upload before transferring bytes.
	if hashes.GCID != "" && hashes.CID != "" && taskID != "" {
		if flashTaskID, hit := d.checkCanFlashUpload(ctx, taskID, hashes.GCID, hashes.CID); hit {
			obj, err := d.waitUploadTaskInfo(ctx, parentID, flashTaskID)
			if err != nil {
				return nil, err
			}
			up(100)
			return obj, nil
		}
	}

	if err := d.uploadToCloud(ctx, token, file, up); err != nil {
		return nil, err
	}

	if taskID == "" {
		return nil, nil
	}
	return d.waitUploadTaskInfo(ctx, parentID, taskID)
}

func (d *GuangYaPanSkill) computeUploadHashes(file model.FileStreamer, up driver.UpdateProgress) (uploadHashes, error) {
	size := file.GetSize()
	var h uploadHashes

	if md5sum := file.GetHash().GetHash(utils.MD5); len(md5sum) == utils.MD5.Width {
		h.MD5 = strings.ToLower(md5sum)
	}
	if size == 0 {
		h.MD5 = emptyFileMD5
		return h, nil
	}
	if file.IsForceStreamUpload() {
		return h, nil
	}

	if size < flashHashThreshold {
		if h.MD5 == "" {
			_, md5sum, err := streamPkg.CacheFullAndHash(file, &up, utils.MD5)
			if err != nil {
				return uploadHashes{}, err
			}
			h.MD5 = strings.ToLower(md5sum)
		}
		return h, nil
	}

	// >= 1 MiB: compute GCID + CID in a single pass while caching the stream for upload.
	gcidHasher := hash_extend.NewGcid(size)
	cidHasher := newCIDHasher(size)
	if _, err := file.CacheFullAndWriter(&up, io.MultiWriter(gcidHasher, cidHasher)); err != nil {
		return uploadHashes{}, err
	}
	h.GCID = strings.ToUpper(hex.EncodeToString(gcidHasher.Sum(nil)))
	h.CID = strings.ToUpper(hex.EncodeToString(cidHasher.Sum(nil)))
	return h, nil
}

// cidHasher implements the 3-segment (head/middle/tail 20 KiB each) SHA1 CID
// used by @guangyapan/upload-sdk-node-multioss.
type cidHasher struct {
	hash     io.Writer
	sumFn    func([]byte) []byte
	segments [][2]int64
	offset   int64
}

func newCIDHasher(size int64) *cidHasher {
	const segLen = int64(20480)
	var segments [][2]int64
	if size < 3*segLen {
		segments = [][2]int64{{0, size}}
	} else {
		mid := size / 3
		segments = [][2]int64{
			{0, segLen},
			{mid, mid + segLen},
			{size - segLen, size},
		}
	}
	h := sha1.New()
	return &cidHasher{
		hash:     h,
		sumFn:    h.Sum,
		segments: segments,
	}
}

func (c *cidHasher) Write(p []byte) (int, error) {
	start := c.offset
	end := start + int64(len(p))
	for _, seg := range c.segments {
		s := max(start, seg[0])
		e := min(end, seg[1])
		if s < e {
			_, _ = c.hash.Write(p[s-start : e-start])
		}
	}
	c.offset = end
	return len(p), nil
}

func (c *cidHasher) Sum(b []byte) []byte {
	return c.sumFn(b)
}

func (d *GuangYaPanSkill) getUploadToken(ctx context.Context, parentID, name string, size int64, hashes uploadHashes) (*uploadTokenData, int, error) {
	var out uploadTokenResp
	res := map[string]any{
		"fileSize": size,
	}
	if hashes.MD5 != "" {
		res["md5"] = hashes.MD5
	}
	if hashes.GCID != "" {
		res["gcid"] = hashes.GCID
	}
	if hashes.CID != "" {
		res["cid"] = hashes.CID
	}
	err := d.postAPIWithAllowCodes(ctx, "/userres/v2/get_res_center_token", map[string]any{
		"capacity": supportedUploadCapacity,
		"name":     name,
		"parentId": parentID,
		"res":      res,
	}, &out, uploadCodeInstant)
	if err != nil {
		return nil, 0, err
	}

	if out.Code == uploadCodeInstant {
		out.Data.AlreadyDone = true
	}
	if out.Data.TaskID == "" && out.Data.inlineFile() == nil {
		return nil, out.Code, errors.New("get upload token failed: empty task id")
	}

	if out.Data.AccessKeyID == "" {
		out.Data.AccessKeyID = out.Data.Creds.AccessKeyID
	}
	if out.Data.SecretAccessKey == "" {
		out.Data.SecretAccessKey = out.Data.Creds.SecretAccessKey
	}
	if out.Data.SessionToken == "" {
		out.Data.SessionToken = out.Data.Creds.SessionToken
	}
	return &out.Data, out.Code, nil
}

func (d *GuangYaPanSkill) checkCanFlashUpload(ctx context.Context, taskID, gcid, cid string) (string, bool) {
	var out checkFlashResp
	err := d.postAPI(ctx, "/userres/v1/check_can_flash_upload", map[string]any{
		"taskId": taskID,
		"gcid":   gcid,
		"cid":    cid,
	}, &out)
	if err != nil || !out.Data.CanFlashUpload {
		return "", false
	}
	if id := strings.TrimSpace(out.Data.TaskID); id != "" {
		return id, true
	}
	return taskID, true
}

func (d *GuangYaPanSkill) waitUploadTaskInfo(ctx context.Context, parentID, taskID string) (model.Obj, error) {
	const (
		maxTry   = 300
		interval = 1 * time.Second
	)
	for i := 0; i < maxTry; i++ {
		var out taskInfoResp
		if err := d.postAPIWithAllowCodes(ctx, "/userres/v1/file/get_info_by_task_id", map[string]any{
			"taskId": taskID,
		}, &out, uploadCodeVerifying); err != nil {
			return nil, err
		}
		if out.Code == 0 {
			if item := out.resolvedFile(); item != nil {
				return fileItemToObj(parentID, item), nil
			}
			return nil, errors.New("upload task completed with empty file id")
		}
		// Only code 147 means backend is still processing; any other code is already rejected by postAPIWithAllowCodes.
		if i == maxTry-1 {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}
	}
	return nil, fmt.Errorf("upload task %s timeout", taskID)
}

func fileItemToObj(parentID string, item *fileItem) model.Obj {
	if item == nil {
		return nil
	}
	p := item.ParentID
	if p == "" {
		p = parentID
	}
	return &model.Object{
		ID:       item.FileID,
		Path:     p,
		Name:     item.FileName,
		Size:     int64(item.FileSize),
		Modified: unixOrZero(item.UTime),
		Ctime:    unixOrZero(item.CTime),
		IsFolder: item.ResType == 2,
	}
}

// --- Multi-cloud upload dispatch ---

func (d *GuangYaPanSkill) uploadToCloud(ctx context.Context, token *uploadTokenData, file model.FileStreamer, up driver.UpdateProgress) error {
	if strings.TrimSpace(token.ObjectPath) == "" || strings.TrimSpace(token.BucketName) == "" {
		return errors.New("upload token missing bucketName or objectPath")
	}
	if strings.TrimSpace(token.AccessKeyID) == "" || strings.TrimSpace(token.SecretAccessKey) == "" || strings.TrimSpace(token.SessionToken) == "" {
		return errors.New("upload token missing STS credentials")
	}

	provider := normalizeProvider(int(token.Provider))
	switch provider {
	case providerOSS:
		return d.uploadToAliyunOSS(ctx, token, file, up)
	case providerOBS:
		return d.uploadToSigV4(ctx, providerOBS, token, file, up)
	case providerTOS:
		return d.uploadToSigV4(ctx, providerTOS, token, file, up)
	default:
		return fmt.Errorf("unsupported upload provider=%d", int(token.Provider))
	}
}

func normalizeProvider(p int) int {
	if p == providerDefault {
		return providerOSS
	}
	return p
}

// --- Aliyun OSS upload (provider 0 / 1) ---

func resolveAliyunOSSEndpoint(token *uploadTokenData) (endpoint string, useCname bool, err error) {
	raw := resolveBucketEndpoint(token.FullEndPoint, token.EndPoint, token.BucketName)
	if raw == "" {
		return "", false, errors.New("upload token missing OSS endpoint")
	}
	useCname = shouldUseOSSCname(raw, token.BucketName)
	return raw, useCname, nil
}

func resolveBucketEndpoint(fullEndPoint, endPoint, bucket string) string {
	if fp := strings.TrimSpace(fullEndPoint); fp != "" {
		return ensureHTTPS(fp)
	}
	ep := strings.TrimSpace(endPoint)
	if ep == "" {
		return ""
	}
	host := stripSchemeAndPath(ep)
	bucket = strings.TrimSpace(bucket)
	if bucket != "" && !strings.HasPrefix(strings.ToLower(host), strings.ToLower(bucket)+".") {
		host = bucket + "." + host
	}
	return ensureHTTPS(host)
}

func shouldUseOSSCname(endpoint, bucket string) bool {
	u, err := url.Parse(ensureHTTPS(endpoint))
	if err != nil || u.Host == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if !hostMatchesDomain(host, "aliyuncs.com") {
		return true
	}
	b := strings.ToLower(strings.TrimSpace(bucket))
	return b != "" && strings.HasPrefix(host, b+".")
}

func hostMatchesDomain(host, domain string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	domain = strings.ToLower(strings.TrimSpace(domain))
	return host == domain || strings.HasSuffix(host, "."+domain)
}

func ensureHTTPS(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		return strings.TrimRight(raw, "/")
	}
	return "https://" + strings.TrimRight(raw, "/")
}

func stripSchemeAndPath(raw string) string {
	u, err := url.Parse(ensureHTTPS(raw))
	if err != nil || u.Host == "" {
		return strings.Trim(strings.TrimSpace(raw), "/")
	}
	return u.Host
}

func ossCallbackOptions(token *uploadTokenData) []oss.Option {
	var opts []oss.Option
	if cb := strings.TrimSpace(token.Callback); cb != "" {
		opts = append(opts, oss.Callback(cb))
	}
	if cbVar := strings.TrimSpace(token.CallbackVar); cbVar != "" {
		opts = append(opts, oss.CallbackVar(cbVar))
	}
	return opts
}

func (d *GuangYaPanSkill) uploadToAliyunOSS(ctx context.Context, token *uploadTokenData, file model.FileStreamer, up driver.UpdateProgress) error {
	endpoint, useCname, err := resolveAliyunOSSEndpoint(token)
	if err != nil {
		return err
	}
	client, err := oss.New(
		endpoint,
		token.AccessKeyID,
		token.SecretAccessKey,
		oss.SecurityToken(token.SessionToken),
		oss.UseCname(useCname),
	)
	if err != nil {
		return fmt.Errorf("create oss client failed: %w", err)
	}
	bucket, err := client.Bucket(token.BucketName)
	if err != nil {
		return fmt.Errorf("create oss bucket failed: %w", err)
	}

	callbackOpts := ossCallbackOptions(token)
	return d.multipartUploadToOSS(ctx, bucket, token.ObjectPath, file, up, callbackOpts)
}

func (d *GuangYaPanSkill) multipartUploadToOSS(ctx context.Context, bucket *oss.Bucket, objectPath string, file model.FileStreamer, up driver.UpdateProgress, completeOpts []oss.Option) error {
	total := file.GetSize()
	partSize := calcUploadPartSize(providerOSS, total)
	imur, err := bucket.InitiateMultipartUpload(objectPath, oss.Sequential())
	if err != nil {
		return err
	}

	partCount := int((total + partSize - 1) / partSize)
	ss, err := streamPkg.NewStreamSectionReader(file, int(partSize), &up)
	if err != nil {
		_ = bucket.AbortMultipartUpload(imur)
		return err
	}

	parts := make([]oss.UploadPart, 0, partCount)
	var uploaded int64
	for i := 0; i < partCount; i++ {
		if utils.IsCanceled(ctx) {
			_ = bucket.AbortMultipartUpload(imur)
			return ctx.Err()
		}

		offset := int64(i) * partSize
		length := min(partSize, total-offset)

		rd, err := ss.GetSectionReader(offset, length)
		if err != nil {
			_ = bucket.AbortMultipartUpload(imur)
			return err
		}

		var part oss.UploadPart
		err = retry.Do(func() error {
			if _, seekErr := rd.Seek(0, io.SeekStart); seekErr != nil {
				return seekErr
			}
			var uploadErr error
			part, uploadErr = bucket.UploadPart(imur, driver.NewLimitedUploadStream(ctx, rd), length, i+1)
			return uploadErr
		},
			retry.Context(ctx),
			retry.Attempts(3),
			retry.DelayType(retry.BackOffDelay),
			retry.Delay(time.Second))
		ss.FreeSectionReader(rd)
		if err != nil {
			_ = bucket.AbortMultipartUpload(imur)
			return fmt.Errorf("failed to upload part %d: %w", i+1, err)
		}
		parts = append(parts, part)
		uploaded += length
		if total > 0 {
			up(100 * float64(uploaded) / float64(total))
		}
	}

	_, err = bucket.CompleteMultipartUpload(imur, parts, completeOpts...)
	return err
}

// --- AWS SigV4 upload for Huawei OBS (provider 3) and Volces TOS (provider 4) ---

type sigV4Config struct {
	BucketURL       string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Region          string
	Service         string
}

func resolveSigV4Config(provider int, token *uploadTokenData) (*sigV4Config, error) {
	switch provider {
	case providerOBS:
		bucketURL := resolveBucketEndpoint(token.FullEndPoint, token.EndPoint, token.BucketName)
		if bucketURL == "" {
			return nil, errors.New("upload token missing OBS endpoint")
		}
		region := strings.TrimSpace(token.Region)
		if region == "" {
			if m := obsRegionPattern.FindStringSubmatch(bucketURL); len(m) > 1 {
				region = m[1]
			}
		}
		if region == "" {
			return nil, errors.New("upload token missing OBS region")
		}
		return &sigV4Config{
			BucketURL:       strings.TrimRight(bucketURL, "/"),
			AccessKeyID:     token.AccessKeyID,
			SecretAccessKey: token.SecretAccessKey,
			SessionToken:    token.SessionToken,
			Region:          region,
			Service:         "s3",
		}, nil

	case providerTOS:
		region := strings.TrimSpace(token.Region)
		if region == "" {
			return nil, errors.New("upload token missing TOS region")
		}
		if fp := strings.TrimSpace(token.FullEndPoint); fp != "" && strings.TrimSpace(token.EndPoint) == "" {
			return &sigV4Config{
				BucketURL:       strings.TrimRight(ensureHTTPS(fp), "/"),
				AccessKeyID:     token.AccessKeyID,
				SecretAccessKey: token.SecretAccessKey,
				SessionToken:    token.SessionToken,
				Region:          region,
				Service:         "tos",
			}, nil
		}
		ep := strings.TrimSpace(token.EndPoint)
		if ep == "" {
			return nil, errors.New("upload token missing TOS endpoint")
		}
		host := stripSchemeAndPath(ep)
		bucket := strings.TrimSpace(token.BucketName)
		if strings.HasPrefix(strings.ToLower(host), strings.ToLower(bucket)+".") {
			host = host[len(bucket)+1:]
		}
		return &sigV4Config{
			BucketURL:       "https://" + bucket + "." + host,
			AccessKeyID:     token.AccessKeyID,
			SecretAccessKey: token.SecretAccessKey,
			SessionToken:    token.SessionToken,
			Region:          region,
			Service:         "tos",
		}, nil

	default:
		return nil, fmt.Errorf("unsupported SigV4 provider=%d", provider)
	}
}

func newUploadHTTPClient() *http.Client {
	src := base.HttpClient
	if src == nil {
		src = http.DefaultClient
	}
	cloned := *src
	if cloned.Timeout == 0 {
		cloned.Timeout = 120 * time.Second
	}
	cloned.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return errors.New("unexpected redirect during cloud upload")
	}
	return &cloned
}

func (d *GuangYaPanSkill) uploadToSigV4(ctx context.Context, provider int, token *uploadTokenData, file model.FileStreamer, up driver.UpdateProgress) error {
	cfg, err := resolveSigV4Config(provider, token)
	if err != nil {
		return err
	}
	httpClient := newUploadHTTPClient()
	total := file.GetSize()

	// TOS uploads files smaller than 5 MiB via a single PutObject (aligned with upload-sdk-node-multioss).
	if provider == providerTOS && total > 0 && total < tosMinPartSize {
		buf, err := io.ReadAll(io.LimitReader(file, total))
		if err != nil {
			return err
		}
		if int64(len(buf)) != total {
			return fmt.Errorf("incomplete read: got %d bytes, want %d", len(buf), total)
		}
		if err := sigV4PutObject(ctx, httpClient, cfg, token.ObjectPath, buf); err != nil {
			return err
		}
		up(100)
		return nil
	}

	partSize := calcUploadPartSize(provider, total)
	uploadID, err := sigV4InitiateMultipart(ctx, httpClient, cfg, token.ObjectPath)
	if err != nil {
		return err
	}

	partCount := int((total + partSize - 1) / partSize)
	ss, err := streamPkg.NewStreamSectionReader(file, int(partSize), &up)
	if err != nil {
		_ = sigV4AbortMultipart(context.Background(), httpClient, cfg, token.ObjectPath, uploadID)
		return err
	}

	type completedPart struct {
		PartNumber int    `xml:"PartNumber"`
		ETag       string `xml:"ETag"`
	}
	parts := make([]completedPart, 0, partCount)
	var uploaded int64

	for i := 0; i < partCount; i++ {
		if utils.IsCanceled(ctx) {
			_ = sigV4AbortMultipart(context.Background(), httpClient, cfg, token.ObjectPath, uploadID)
			return ctx.Err()
		}

		offset := int64(i) * partSize
		length := min(partSize, total-offset)
		rd, err := ss.GetSectionReader(offset, length)
		if err != nil {
			_ = sigV4AbortMultipart(context.Background(), httpClient, cfg, token.ObjectPath, uploadID)
			return err
		}
		partData, readErr := io.ReadAll(io.LimitReader(rd, length))
		ss.FreeSectionReader(rd)
		if readErr != nil {
			_ = sigV4AbortMultipart(context.Background(), httpClient, cfg, token.ObjectPath, uploadID)
			return readErr
		}

		var etag string
		err = retry.Do(func() error {
			var uploadErr error
			etag, uploadErr = sigV4UploadPart(ctx, httpClient, cfg, token.ObjectPath, uploadID, i+1, partData)
			return uploadErr
		},
			retry.Context(ctx),
			retry.Attempts(3),
			retry.DelayType(retry.BackOffDelay),
			retry.Delay(time.Second))
		if err != nil {
			_ = sigV4AbortMultipart(context.Background(), httpClient, cfg, token.ObjectPath, uploadID)
			return fmt.Errorf("failed to upload part %d: %w", i+1, err)
		}
		parts = append(parts, completedPart{
			PartNumber: i + 1,
			ETag:       `"` + strings.Trim(etag, `"`) + `"`,
		})
		uploaded += length
		if total > 0 {
			up(100 * float64(uploaded) / float64(total))
		}
	}

	type completeReq struct {
		XMLName xml.Name        `xml:"CompleteMultipartUpload"`
		Parts   []completedPart `xml:"Part"`
	}
	payload, err := xml.Marshal(completeReq{Parts: parts})
	if err != nil {
		return err
	}
	return sigV4CompleteMultipart(ctx, httpClient, cfg, token.ObjectPath, uploadID, payload)
}

func sigV4InitiateMultipart(ctx context.Context, client *http.Client, cfg *sigV4Config, objectPath string) (string, error) {
	targetURL := buildObjectURL(cfg.BucketURL, objectPath, "uploads")
	respBody, _, err := sigV4Do(ctx, client, cfg, http.MethodPost, targetURL, nil, nil)
	if err != nil {
		return "", err
	}
	var res struct {
		UploadID string `xml:"UploadId"`
	}
	if err := xml.Unmarshal(respBody, &res); err != nil {
		return "", fmt.Errorf("decode initiate multipart response: %w", err)
	}
	uploadID := strings.TrimSpace(res.UploadID)
	if uploadID == "" {
		return "", errors.New("initiate multipart response missing UploadId")
	}
	return uploadID, nil
}

func sigV4UploadPart(ctx context.Context, client *http.Client, cfg *sigV4Config, objectPath, uploadID string, partNumber int, data []byte) (string, error) {
	query := fmt.Sprintf("partNumber=%d&uploadId=%s", partNumber, encodeSigV4Component(uploadID))
	targetURL := buildObjectURL(cfg.BucketURL, objectPath, query)
	_, headers, err := sigV4Do(ctx, client, cfg, http.MethodPut, targetURL, nil, data)
	if err != nil {
		return "", err
	}
	etag := strings.Trim(strings.TrimSpace(headers.Get("ETag")), `"`)
	if etag == "" {
		return "", errors.New("upload part response missing ETag")
	}
	return etag, nil
}

func sigV4CompleteMultipart(ctx context.Context, client *http.Client, cfg *sigV4Config, objectPath, uploadID string, xmlBody []byte) error {
	query := "uploadId=" + encodeSigV4Component(uploadID)
	targetURL := buildObjectURL(cfg.BucketURL, objectPath, query)
	respBody, _, err := sigV4Do(ctx, client, cfg, http.MethodPost, targetURL, map[string]string{
		"Content-Type": "application/xml",
	}, xmlBody)
	if err != nil {
		return err
	}
	var errResp struct {
		XMLName xml.Name `xml:"Error"`
		Code    string   `xml:"Code"`
		Message string   `xml:"Message"`
	}
	if xml.Unmarshal(respBody, &errResp) == nil && errResp.Code != "" {
		return fmt.Errorf("complete multipart failed: %s %s", errResp.Code, errResp.Message)
	}
	var okResp struct {
		XMLName xml.Name `xml:"CompleteMultipartUploadResult"`
		ETag    string   `xml:"ETag"`
	}
	if err := xml.Unmarshal(respBody, &okResp); err != nil || strings.TrimSpace(okResp.ETag) == "" {
		return errors.New("complete multipart response missing ETag")
	}
	return nil
}

func sigV4AbortMultipart(ctx context.Context, client *http.Client, cfg *sigV4Config, objectPath, uploadID string) error {
	query := "uploadId=" + encodeSigV4Component(uploadID)
	targetURL := buildObjectURL(cfg.BucketURL, objectPath, query)
	_, _, err := sigV4Do(ctx, client, cfg, http.MethodDelete, targetURL, nil, nil)
	return err
}

func sigV4PutObject(ctx context.Context, client *http.Client, cfg *sigV4Config, objectPath string, data []byte) error {
	targetURL := buildObjectURL(cfg.BucketURL, objectPath, "")
	_, _, err := sigV4Do(ctx, client, cfg, http.MethodPut, targetURL, nil, data)
	return err
}

func sigV4Do(ctx context.Context, client *http.Client, cfg *sigV4Config, method, targetURL string, extraHeaders map[string]string, body []byte) ([]byte, http.Header, error) {
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = driver.NewLimitedUploadStream(ctx, bytes.NewReader(body))
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return nil, nil, err
	}
	if len(body) > 0 {
		req.ContentLength = int64(len(body))
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	if err := signAWSV4(req, cfg, body, time.Now().UTC()); err != nil {
		return nil, nil, err
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, resp.Header, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := string(respBody)
		if len(snippet) > 300 {
			snippet = snippet[:300]
		}
		return respBody, resp.Header, fmt.Errorf("S3/SigV4 HTTP %d: %s", resp.StatusCode, snippet)
	}
	return respBody, resp.Header, nil
}

func signAWSV4(req *http.Request, cfg *sigV4Config, body []byte, now time.Time) error {
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := amzDate[:8]
	payloadHash := sha256Hex(body)

	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)
	if cfg.SessionToken != "" {
		req.Header.Set("x-amz-security-token", cfg.SessionToken)
	}

	headerMap := map[string]string{
		"host": req.URL.Host,
	}
	for k, vals := range req.Header {
		lk := strings.ToLower(k)
		headerMap[lk] = strings.TrimSpace(strings.Join(vals, ","))
	}
	keys := make([]string, 0, len(headerMap))
	for k := range headerMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canonicalHeaders strings.Builder
	for _, k := range keys {
		canonicalHeaders.WriteString(k)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(headerMap[k])
		canonicalHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(keys, ";")

	canonicalURI := canonicalSigV4Path(req.URL)
	canonicalQuery := canonicalQueryString(req.URL.RawQuery)

	canonicalReq := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, cfg.Region, cfg.Service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256Hex([]byte(canonicalReq)),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+cfg.SecretAccessKey), dateStamp)
	kRegion := hmacSHA256(kDate, cfg.Region)
	kService := hmacSHA256(kRegion, cfg.Service)
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	auth := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		cfg.AccessKeyID, scope, signedHeaders, signature)
	req.Header.Set("Authorization", auth)
	return nil
}

func canonicalSigV4Path(u *url.URL) string {
	if u == nil {
		return "/"
	}
	if u.RawPath != "" {
		if strings.HasPrefix(u.RawPath, "/") {
			return u.RawPath
		}
		return "/" + u.RawPath
	}
	p := u.Path
	if p == "" || p == "/" {
		return "/"
	}
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i, part := range parts {
		parts[i] = encodeSigV4Component(part)
	}
	return "/" + strings.Join(parts, "/")
}

func buildObjectURL(bucketURL, objectPath, rawQuery string) string {
	baseURL := strings.TrimRight(bucketURL, "/")
	parts := strings.Split(strings.TrimLeft(objectPath, "/"), "/")
	for i, part := range parts {
		parts[i] = encodeSigV4Component(part)
	}
	encodedPath := strings.Join(parts, "/")
	if rawQuery != "" {
		return baseURL + "/" + encodedPath + "?" + rawQuery
	}
	return baseURL + "/" + encodedPath
}

func canonicalQueryString(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	pairs := strings.Split(rawQuery, "&")
	type kv struct{ k, v string }
	list := make([]kv, 0, len(pairs))
	for _, p := range pairs {
		if p == "" {
			continue
		}
		k, v, _ := strings.Cut(p, "=")
		dk, err1 := url.QueryUnescape(k)
		if err1 != nil {
			dk = k
		}
		dv, err2 := url.QueryUnescape(v)
		if err2 != nil {
			dv = v
		}
		list = append(list, kv{
			k: encodeSigV4Component(dk),
			v: encodeSigV4Component(dv),
		})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].k == list[j].k {
			return list[i].v < list[j].v
		}
		return list[i].k < list[j].k
	})
	out := make([]string, len(list))
	for i, item := range list {
		out[i] = item.k + "=" + item.v
	}
	return strings.Join(out, "&")
}

func encodeSigV4Component(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

// --- Upload part sizing (aligned with @guangyapan/upload-sdk-node-multioss) ---

func calcUploadPartSize(provider int, size int64) int64 {
	const (
		mb = int64(1024 * 1024)
		gb = int64(1024 * 1024 * 1024)
	)
	maxParts := int64(s3MaxPartCount)
	if normalizeProvider(provider) == providerOSS {
		maxParts = ossMaxPartCount
	}

	var partSize int64
	switch {
	case size <= 100*mb:
		partSize = 1 * mb
	case size <= 1*gb:
		partSize = 2 * mb
	case size <= 10*gb:
		partSize = 4 * mb
	default:
		partSize = 8 * mb
	}

	if size > 0 {
		minRequired := (size + maxParts - 1) / maxParts
		if partSize < minRequired {
			partSize = minRequired
		}
		if size > partSize && partSize < minPartSize {
			partSize = minPartSize
		}
	}
	if normalizeProvider(provider) == providerTOS {
		if partSize < tosMinPartSize {
			partSize = tosMinPartSize
		}
		for size > 0 && partSize < maxPartSize && (size+partSize-1)/partSize > maxParts {
			partSize *= 2
		}
	}
	if partSize > maxPartSize {
		partSize = maxPartSize
	}
	return partSize
}
