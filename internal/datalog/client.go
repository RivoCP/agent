package datalog

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type Job struct {
	DatalogID int                    `json:"datalog_id"`
	ServerID  int                    `json:"server_id"`
	DBTable   string                 `json:"dbtable"`
	DBIdx     string                 `json:"dbidx"`
	Action    string                 `json:"action"` // i, u, d
	Old       map[string]any         `json:"old"`
	New       map[string]any         `json:"new"`
	Tstamp    int64                  `json:"tstamp"`
}

type JobsResponse struct {
	ServerID      int   `json:"server_id"`
	LastDatalogID int   `json:"last_datalog_id"`
	Jobs          []Job `json:"jobs"`
}

type MonitorPayload struct {
	ServerID          int            `json:"server_id"`
	Load1             float64        `json:"load_1"`
	Load5             float64        `json:"load_5"`
	Load15            float64        `json:"load_15"`
	UpDays            int            `json:"up_days"`
	UpHours           int            `json:"up_hours"`
	UpMinutes         int            `json:"up_minutes"`
	OSName            string         `json:"os_name"`
	OSVersion         string         `json:"os_version"`
	MemTotalBytes     uint64         `json:"mem_total_bytes"`
	MemAvailableBytes uint64         `json:"mem_available_bytes"`
	MemCachedBytes    uint64         `json:"mem_cached_bytes"`
	Services          map[string]int `json:"services"`
}

type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

func NewClient(baseURL, token string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Token:   token,
		HTTP: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

func (c *Client) FetchJobs(ctx context.Context, serverID, afterID int) (JobsResponse, error) {
	var out JobsResponse
	url := fmt.Sprintf("%s/agent/jobs?server_id=%d&after_id=%d", c.BaseURL, serverID, afterID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return out, err
	}
	c.setHeaders(req)

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("agent/jobs returned HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return out, err
	}
	return out, nil
}

func truncateAckMessage(msg string, maxRunes int) string {
	runes := []rune(msg)
	if len(runes) <= maxRunes {
		return msg
	}
	return string(runes[:maxRunes-3]) + "..."
}

func (c *Client) AckJob(ctx context.Context, serverID, datalogID int, status, message string) error {
	body, err := json.Marshal(map[string]any{
		"server_id": serverID,
		"status":    status,
		"message":   truncateAckMessage(message, 950),
	})
	if err != nil {
		return err
	}
	url := fmt.Sprintf("%s/agent/jobs/%d/ack", c.BaseURL, datalogID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	c.setHeaders(req)

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("agent/jobs/%d/ack returned HTTP %d", datalogID, resp.StatusCode)
	}
	return nil
}

func (c *Client) PushMonitor(ctx context.Context, payload MonitorPayload) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	url := fmt.Sprintf("%s/agent/monitor", c.BaseURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	c.setHeaders(req)

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("agent/monitor returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) setHeaders(req *http.Request) {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
}
