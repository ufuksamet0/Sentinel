package osearch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Minimal OpenSearch client (stdlib only). Security plugin disabled locally
// (OPENSEARCH_URL like http://localhost:9201); prod must enable TLS+auth.

type Client struct {
	Base   string
	HTTP   *http.Client
	Index  string
}

func New(base string) *Client {
	return &Client{Base: strings.TrimRight(base, "/"), HTTP: &http.Client{Timeout: 5 * time.Second}, Index: "sentinel-events"}
}

func (c *Client) Available() bool {
	if c.Base == "" {
		return false
	}
	resp, err := c.HTTP.Get(c.Base + "/")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == 200
}

func (c *Client) EnsureIndex() error {
	body, _ := json.Marshal(map[string]any{"mappings": map[string]any{"properties": map[string]any{
		"event_id": map[string]string{"type": "keyword"},
		"source_id": map[string]string{"type": "keyword"},
		"asset_id":  map[string]string{"type": "keyword"},
		"ts":        map[string]string{"type": "date"},
		// simple analyzer: lowercase + split on non-letters, so
		// "mimikatz.exe" indexes as mimikatz + exe (standard keeps it whole).
		"data": map[string]string{"type": "text", "analyzer": "simple"},
	}}})
	req, _ := http.NewRequest("PUT", c.Base+"/"+c.Index, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != 200 && resp.StatusCode != 201 && resp.StatusCode != 400 {
		return fmt.Errorf("ensure index: %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) IndexDoc(id string, doc map[string]any) error {
	body, _ := json.Marshal(doc)
	req, _ := http.NewRequest("PUT", c.Base+"/"+c.Index+"/_doc/"+id, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != 200 && resp.StatusCode != 201 {
		return fmt.Errorf("index: %d", resp.StatusCode)
	}
	return nil
}

func BuildQuery(q string, size int) map[string]any {
	return map[string]any{"size": size, "query": map[string]any{"multi_match": map[string]any{"query": q, "fields": []string{"data", "event_id", "source_id"}}}}
}

func (c *Client) Search(q string, size int) ([]map[string]any, error) {
	body, _ := json.Marshal(BuildQuery(q, size))
	resp, err := c.HTTP.Post(c.Base+"/"+c.Index+"/_search", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out struct {
		Hits struct {
			Hits []struct {
				ID     string         `json:"_id"`
				Score  float64        `json:"_score"`
				Source map[string]any `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	var res []map[string]any
	for _, h := range out.Hits.Hits {
		h.Source["_id"] = h.ID
		h.Source["_score"] = h.Score
		res = append(res, h.Source)
	}
	return res, nil
}
