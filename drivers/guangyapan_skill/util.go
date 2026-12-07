package guangyapan_skill

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/OpenListTeam/OpenList/v4/internal/op"
	"github.com/go-resty/resty/v2"
	"github.com/google/uuid"
	"golang.org/x/time/rate"
)

// --- HTTP request helpers ---

func isAuthExpiredCode(code int) bool {
	return code == 110 || code == 117 || code == 118
}

func decodeFallbackJSON(body []byte, dst any) {
	if len(body) == 0 || dst == nil {
		return
	}
	_ = json.Unmarshal(body, dst)
}

func (d *GuangYaPanSkill) accountErr(desc, short string, resp *resty.Response) string {
	msg := strings.TrimSpace(desc)
	if msg == "" {
		msg = strings.TrimSpace(short)
	}
	if msg == "" && resp != nil {
		msg = strings.TrimSpace(resp.String())
	}
	if msg == "" && resp != nil {
		msg = fmt.Sprintf("status=%d", resp.StatusCode())
	}
	if msg == "" {
		msg = "unknown error"
	}
	return msg
}

func (d *GuangYaPanSkill) persist() {
	if d.ID != 0 {
		op.MustSaveDriverStorage(d)
	}
}

func (d *GuangYaPanSkill) apiRateLimitWait(ctx context.Context, path string) error {
	value, _ := d.apiRateLimit.LoadOrStore(path, rate.NewLimiter(rate.Every(apiRateInterval), 1))
	return value.(*rate.Limiter).Wait(ctx)
}

func (d *GuangYaPanSkill) postAPI(ctx context.Context, path string, body any, out any) error {
	return d.postAPIWithAllowCodes(ctx, path, body, out)
}

func (d *GuangYaPanSkill) postAPIWithAllowCodes(ctx context.Context, path string, body any, out any, allowCodes ...int) error {
	if err := d.ensureAccessToken(ctx); err != nil {
		return err
	}
	if err := d.apiRateLimitWait(ctx, path); err != nil {
		return err
	}

	for attempt := 0; attempt < 2; attempt++ {
		accessToken, refreshToken := d.getTokens()
		resp, err := d.apiClient.R().
			SetContext(ctx).
			SetHeader("Authorization", "Bearer "+accessToken).
			SetBody(body).
			Post(path)
		if err != nil {
			return err
		}

		var envelope apiEnvelope
		unmarshalErr := json.Unmarshal(resp.Body(), &envelope)
		authExpired := resp.StatusCode() == 401 || (resp.IsSuccess() && unmarshalErr == nil && isAuthExpiredCode(envelope.Code))
		if authExpired {
			if attempt == 1 || strings.TrimSpace(refreshToken) == "" {
				return errAuthExpired
			}
			if err := d.refreshToken(ctx, accessToken, refreshToken); err != nil {
				return err
			}
			continue
		}
		if resp.IsError() {
			return fmt.Errorf("request failed: status=%d body=%s", resp.StatusCode(), strings.TrimSpace(resp.String()))
		}
		if unmarshalErr != nil {
			return fmt.Errorf("invalid api response: %w", unmarshalErr)
		}
		if envelope.Code != 0 && !slices.Contains(allowCodes, envelope.Code) {
			msg := strings.TrimSpace(envelope.Msg)
			if msg == "" {
				msg = strings.TrimSpace(resp.String())
			}
			return fmt.Errorf("request failed: code=%d msg=%s", envelope.Code, msg)
		}
		if out != nil {
			if err := json.Unmarshal(resp.Body(), out); err != nil {
				return fmt.Errorf("decode api response: %w", err)
			}
		}
		return nil
	}
	return errors.New("request failed after token refresh")
}

// --- Task polling helpers ---

func (d *GuangYaPanSkill) waitTaskDone(ctx context.Context, taskID string) error {
	const (
		maxTry   = 600
		interval = 1 * time.Second
	)
	for i := 0; i < maxTry; i++ {
		var out taskStatusResp
		if err := d.postAPI(ctx, "/userres/v1/get_task_status", map[string]any{
			"taskId": taskID,
		}, &out); err != nil {
			return err
		}
		switch int(out.Data.Status) {
		case 2:
			return nil
		case -1, 3:
			detailMsg := strings.TrimSpace(out.Data.Detail.Msg)
			if detailMsg != "" {
				return fmt.Errorf("task %s failed (code=%d): %s", taskID, out.Data.Detail.Code, detailMsg)
			}
			return fmt.Errorf("task %s failed with status=%d", taskID, out.Data.Status)
		}
		if i == maxTry-1 {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
	return fmt.Errorf("task %s timeout", taskID)
}

// --- Pagination & normalization helpers ---

func clampPageSize(v int) int {
	if v <= 0 || v > maxPageSize {
		return maxPageSize
	}
	return v
}

func hasNextListPage(hasMore *bool, total *int, respPageSize, reqPageSize, batchLen, seen int) bool {
	if batchLen == 0 {
		return false
	}
	if hasMore != nil {
		return *hasMore
	}
	if total != nil && *total >= 0 {
		return seen < *total
	}
	effectiveSize := reqPageSize
	if respPageSize > 0 {
		effectiveSize = respPageSize
	}
	return batchLen >= effectiveSize
}

func pageFingerprint(items []fileItem) string {
	h := sha256.New()
	for _, item := range items {
		_, _ = h.Write([]byte(item.FileID))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func normalizeSkillDeviceID(v string) string {
	id, err := uuid.Parse(strings.TrimSpace(v))
	if err != nil || id.Version() != 5 {
		return ""
	}
	return id.String()
}
