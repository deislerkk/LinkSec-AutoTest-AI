package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
)

// ── 资产管理 + 组件管理 ─────────────────────────────────────────────
func (s *Server) registerAssets(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/assets", s.handleListAssets)
	mux.HandleFunc("POST /api/assets", s.handleCreateAsset)
	mux.HandleFunc("GET /api/assets/stats", s.handleAssetsStats)
	mux.HandleFunc("POST /api/assets/import", s.handleAssetsImport)
	mux.HandleFunc("GET /api/assets/export", s.handleAssetsExport)
	mux.HandleFunc("POST /api/assets/merge", s.handleAssetsMerge)
	mux.HandleFunc("GET /api/assets/{aid}", s.handleAssetOps)
	mux.HandleFunc("PUT /api/assets/{aid}", s.handleAssetOps)
	mux.HandleFunc("DELETE /api/assets/{aid}", s.handleAssetOps)
	mux.HandleFunc("POST /api/assets/{aid}/link-vuln", s.handleAssetLinkVuln)
	mux.HandleFunc("POST /api/assets/{aid}/link-scan", s.handleAssetLinkScan)

	mux.HandleFunc("GET /api/components", s.handleListComponents)
	mux.HandleFunc("POST /api/components", s.handleCreateComponent)
	mux.HandleFunc("GET /api/components/stats", s.handleComponentsStats)
	mux.HandleFunc("POST /api/components/extract", s.handleComponentsExtract)
	mux.HandleFunc("GET /api/components/{cid}", s.handleComponentOps)
	mux.HandleFunc("PUT /api/components/{cid}", s.handleComponentOps)
	mux.HandleFunc("DELETE /api/components/{cid}", s.handleComponentOps)
	mux.HandleFunc("GET /api/components/{cid}/vulns", s.handleComponentVulns)
	mux.HandleFunc("POST /api/components/{cid}/vulns", s.handleComponentVulns)
}

func (s *Server) handleListAssets(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	atype, risk := q.Get("type"), q.Get("risk")
	page, per := atoiDefault(q.Get("page"), 1), atoiDefault(q.Get("per_page"), 50)
	items := []any{}
	for _, raw := range s.assets.list() {
		var a map[string]any
		if jsonUnmarshal(raw, &a) != nil {
			continue
		}
		if atype != "" && a["type"] != atype {
			continue
		}
		if risk != "" && a["risk"] != risk {
			continue
		}
		items = append(items, a)
	}
	total := len(items)
	start := (page - 1) * per
	if start > total {
		start = total
	}
	end := start + per
	if end > total {
		end = total
	}
	writeJSON(w, 200, map[string]any{"data": items[start:end], "total": total,
		"page": page, "per_page": per, "pages": (total + per - 1) / per})
}

func (s *Server) handleCreateAsset(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	// 去重（对齐 asset_store：同 type+value 返回 duplicate）
	for _, raw := range s.assets.list() {
		var a map[string]any
		if jsonUnmarshal(raw, &a) == nil && a["type"] == d["type"] && a["value"] == d["value"] {
			writeJSON(w, 200, map[string]any{"asset": a, "duplicate": true})
			return
		}
	}
	aid := genID()
	d["id"] = aid
	d["created_at"] = nowISO()
	if d["vuln_ids"] == nil {
		d["vuln_ids"] = []any{}
	}
	if d["tags"] == nil {
		d["tags"] = []any{}
	}
	s.assets.put(aid, d)
	s.Audit("asset_create", fmt.Sprintf("新增资产 %v:%v", d["type"], d["value"]))
	s.Persist()
	writeJSON(w, 201, d)
}

func (s *Server) handleAssetsStats(w http.ResponseWriter, r *http.Request) {
	stats := map[string]any{"total": 0, "by_type": map[string]int{}, "by_risk": map[string]int{}}
	for _, raw := range s.assets.list() {
		var a map[string]any
		if jsonUnmarshal(raw, &a) != nil {
			continue
		}
		stats["total"] = stats["total"].(int) + 1
		bt := stats["by_type"].(map[string]int)
		br := stats["by_risk"].(map[string]int)
		bt[fmt.Sprint(a["type"])]++
		br[fmt.Sprint(a["risk"])]++
	}
	writeJSON(w, 200, stats)
}

func (s *Server) handleAssetsImport(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Items []map[string]any `json:"items"`
	}
	_ = readJSON(r, &d)
	created, dup := 0, 0
	for _, it := range d.Items {
		exists := false
		for _, raw := range s.assets.list() {
			var a map[string]any
			if jsonUnmarshal(raw, &a) == nil && a["type"] == it["type"] && a["value"] == it["value"] {
				exists = true
			}
		}
		if exists {
			dup++
			continue
		}
		it["id"] = genID()
		it["created_at"] = nowISO()
		s.assets.put(fmt.Sprint(it["id"]), it)
		created++
	}
	s.Audit("asset_import", fmt.Sprintf("导入资产：新增 %d，重复 %d", created, dup))
	s.Persist()
	writeJSON(w, 200, map[string]any{"created": created, "duplicates": dup})
}

func (s *Server) handleAssetsExport(w http.ResponseWriter, r *http.Request) {
	items := []any{}
	for _, raw := range s.assets.list() {
		var a map[string]any
		if jsonUnmarshal(raw, &a) == nil {
			items = append(items, a)
		}
	}
	w.Header().Set("Content-Disposition", "attachment; filename=assets.json")
	writeJSON(w, 200, map[string]any{"items": items, "exported_at": nowISO()})
}

func (s *Server) handleAssetsMerge(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Source []string `json:"source_ids"`
		Target string   `json:"target_id"`
	}
	_ = readJSON(r, &d)
	var target map[string]any
	if !s.assets.get(d.Target, &target) {
		writeJSON(w, 404, map[string]any{"error": "目标资产不存在"})
		return
	}
	merged := 0
	for _, sid := range d.Source {
		if sid == d.Target {
			continue
		}
		var src map[string]any
		if s.assets.get(sid, &src) {
			// 合并 vuln_ids / tags
			vidMap := map[string]bool{}
			for _, v := range anySlice(target["vuln_ids"]) {
				vidMap[fmt.Sprint(v)] = true
			}
			for _, v := range anySlice(src["vuln_ids"]) {
				vidMap[fmt.Sprint(v)] = true
			}
			target["vuln_ids"] = mapKeys(vidMap)
			s.assets.del(sid)
			merged++
		}
	}
	s.assets.put(d.Target, target)
	s.Audit("asset_merge", fmt.Sprintf("合并资产 %d 项 → %s", merged, d.Target))
	s.Persist()
	writeJSON(w, 200, map[string]any{"merged": merged, "asset": target})
}

func (s *Server) handleAssetOps(w http.ResponseWriter, r *http.Request) {
	aid := pathValue(r, "aid")
	var a map[string]any
	if !s.assets.get(aid, &a) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, 200, a)
	case http.MethodPut:
		var d map[string]any
		_ = readJSON(r, &d)
		for k, v := range d {
			a[k] = v
		}
		s.assets.put(aid, a)
		s.Persist()
		writeJSON(w, 200, a)
	case http.MethodDelete:
		s.assets.del(aid)
		s.Persist()
		writeJSON(w, 200, map[string]any{"deleted": aid})
	}
}

func (s *Server) handleAssetLinkVuln(w http.ResponseWriter, r *http.Request) {
	aid := pathValue(r, "aid")
	var a map[string]any
	if !s.assets.get(aid, &a) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	var d struct {
		VulnID string `json:"vuln_id"`
	}
	_ = readJSON(r, &d)
	ids := anySlice(a["vuln_ids"])
	ids = append(ids, d.VulnID)
	a["vuln_ids"] = dedupAny(ids)
	s.assets.put(aid, a)
	s.Persist()
	writeJSON(w, 200, a)
}

func (s *Server) handleAssetLinkScan(w http.ResponseWriter, r *http.Request) {
	aid := pathValue(r, "aid")
	var a map[string]any
	if !s.assets.get(aid, &a) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	var d struct {
		ScanID string `json:"scan_id"`
	}
	_ = readJSON(r, &d)
	ids := anySlice(a["scan_ids"])
	ids = append(ids, d.ScanID)
	a["scan_ids"] = dedupAny(ids)
	if a["scan_count"] != nil {
		a["scan_count"] = a["scan_count"].(float64) + 1
	} else {
		a["scan_count"] = float64(1)
	}
	a["last_scan"] = nowISO()
	s.assets.put(aid, a)
	s.Persist()
	writeJSON(w, 200, a)
}

// ── 组件 ───────────────────────────────────────────────────────────
func (s *Server) handleListComponents(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.components.list())
}

func (s *Server) handleCreateComponent(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	cid := genID()
	d["id"] = cid
	d["created_at"] = nowISO()
	if d["vuln_ids"] == nil {
		d["vuln_ids"] = []any{}
	}
	s.components.put(cid, d)
	s.Audit("component_create", fmt.Sprintf("新增组件 %v %v", d["name"], d["version"]))
	s.Persist()
	writeJSON(w, 201, d)
}

func (s *Server) handleComponentsStats(w http.ResponseWriter, r *http.Request) {
	total, withVuln := 0, 0
	byHost := map[string]int{}
	for _, raw := range s.components.list() {
		var c map[string]any
		if jsonUnmarshal(raw, &c) != nil {
			continue
		}
		total++
		if len(anySlice(c["vuln_ids"])) > 0 {
			withVuln++
		}
		byHost[fmt.Sprint(c["host"])]++
	}
	writeJSON(w, 200, map[string]any{"total": total, "with_vulns": withVuln, "by_host": byHost})
}

// handleComponentsExtract 从扫描服务指纹提取组件（对齐 components.extract_by_scan_id 语义的简化版）。
func (s *Server) handleComponentsExtract(w http.ResponseWriter, r *http.Request) {
	var d struct {
		ScanID string `json:"scan_id"`
	}
	_ = readJSON(r, &d)
	sc := s.engine.GetScan(d.ScanID)
	if sc == nil {
		writeJSON(w, 404, map[string]any{"error": "扫描不存在"})
		return
	}
	created, updated := 0, 0
	for _, h := range sc.Hosts {
		for _, p := range h.Ports {
			if p.Service == "" || p.Service == "unknown" {
				continue
			}
			key := fmt.Sprintf("%s:%d:%s", h.IP, p.Port, p.Service)
			found := false
			for _, raw := range s.components.list() {
				var c map[string]any
				if jsonUnmarshal(raw, &c) == nil && c["dedup_key"] == key {
					c["version"] = p.Version
					c["updated_at"] = nowISO()
					s.components.put(fmt.Sprint(c["id"]), c)
					found, updated = true, updated+1
				}
			}
			if !found {
				cid := genID()
				s.components.put(cid, map[string]any{
					"id": cid, "name": p.Service, "version": p.Version,
					"host": h.IP, "port": p.Port, "proto": p.Proto,
					"dedup_key": key, "vuln_ids": []any{},
					"created_at": nowISO(), "updated_at": nowISO(),
				})
				created++
			}
		}
	}
	s.Audit("component_extract", fmt.Sprintf("扫描 %s 自动提取组件：新增 %d，更新 %d", d.ScanID, created, updated))
	s.Persist()
	writeJSON(w, 200, map[string]any{"created": created, "updated": updated})
}

func (s *Server) handleComponentOps(w http.ResponseWriter, r *http.Request) {
	cid := pathValue(r, "cid")
	var c map[string]any
	if !s.components.get(cid, &c) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, 200, c)
	case http.MethodPut:
		var d map[string]any
		_ = readJSON(r, &d)
		for k, v := range d {
			c[k] = v
		}
		s.components.put(cid, c)
		s.Persist()
		writeJSON(w, 200, c)
	case http.MethodDelete:
		s.components.del(cid)
		s.Persist()
		writeJSON(w, 200, map[string]any{"deleted": cid})
	}
}

func (s *Server) handleComponentVulns(w http.ResponseWriter, r *http.Request) {
	cid := pathValue(r, "cid")
	var c map[string]any
	if !s.components.get(cid, &c) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	if r.Method == http.MethodPost {
		var d struct {
			VulnID string `json:"vuln_id"`
		}
		_ = readJSON(r, &d)
		c["vuln_ids"] = dedupAny(append(anySlice(c["vuln_ids"]), d.VulnID))
		s.components.put(cid, c)
		s.Persist()
	}
	writeJSON(w, 200, c["vuln_ids"])
}

// ── 工具函数 ───────────────────────────────────────────────────────
func jsonUnmarshal(raw []byte, out any) error {
	return json.Unmarshal(raw, out)
}

func anySlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return []any{}
}

func dedupAny(in []any) []any {
	seen := map[string]bool{}
	var out []any
	for _, v := range in {
		k := fmt.Sprint(v)
		if !seen[k] {
			seen[k] = true
			out = append(out, v)
		}
	}
	return out
}

func mapKeys(m map[string]bool) []any {
	out := []any{}
	for k := range m {
		out = append(out, k)
	}
	return out
}

func atoiDefault(s string, def int) int {
	var v int
	if _, err := fmt.Sscanf(s, "%d", &v); err != nil {
		return def
	}
	return v
}

func containsStr(list []string, x string) bool {
	for _, s := range list {
		if s == x {
			return true
		}
	}
	return false
}
