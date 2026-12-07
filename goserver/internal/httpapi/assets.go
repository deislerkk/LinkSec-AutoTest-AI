package httpapi

import (
	"fmt"
	"net/http"

	"linksec/goserver/internal/gov"
	"linksec/goserver/internal/records"
)

// ── 资产管理 + 组件管理 ─────────────────────────────────────────────
func (s *Server) registerAssets(r *gov.Router) {
	r.HandleFunc("GET /api/assets", s.handleListAssets)
	r.HandleFunc("POST /api/assets", s.handleCreateAsset)
	r.HandleFunc("GET /api/assets/stats", s.handleAssetsStats)
	r.HandleFunc("POST /api/assets/import", s.handleAssetsImport)
	r.HandleFunc("GET /api/assets/export", s.handleAssetsExport)
	r.HandleFunc("POST /api/assets/merge", s.handleAssetsMerge)
	assetOps := recordOps(s.cols.assets, "aid")
	r.HandleFunc("GET /api/assets/{aid}", assetOps)
	r.HandleFunc("PUT /api/assets/{aid}", assetOps)
	r.HandleFunc("DELETE /api/assets/{aid}", assetOps)
	r.HandleFunc("POST /api/assets/{aid}/link-vuln", s.handleAssetLinkVuln)
	r.HandleFunc("POST /api/assets/{aid}/link-scan", s.handleAssetLinkScan)

	r.HandleFunc("GET /api/components", s.handleListComponents)
	r.HandleFunc("POST /api/components", s.handleCreateComponent)
	r.HandleFunc("GET /api/components/stats", s.handleComponentsStats)
	r.HandleFunc("POST /api/components/extract", s.handleComponentsExtract)
	componentOps := recordOps(s.cols.components, "cid")
	r.HandleFunc("GET /api/components/{cid}", componentOps)
	r.HandleFunc("PUT /api/components/{cid}", componentOps)
	r.HandleFunc("DELETE /api/components/{cid}", componentOps)
	r.HandleFunc("GET /api/components/{cid}/vulns", s.handleComponentVulns)
	r.HandleFunc("POST /api/components/{cid}/vulns", s.handleComponentVulns)
}

// sameAsset 是资产去重的唯一判定：type + value 相同即同一资产。
func sameAsset(a records.Record, atype, value any) bool {
	return a["type"] == atype && a["value"] == value
}

// findAsset 在资产集合里按 type + value 查找。
func (s *Server) findAsset(atype, value any) (records.Record, bool) {
	for _, a := range s.cols.assets.List() {
		if sameAsset(a, atype, value) {
			return a, true
		}
	}
	return nil, false
}

func (s *Server) handleListAssets(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	atype, risk := q.Get("type"), q.Get("risk")
	page, per := atoiDefault(q.Get("page"), 1), atoiDefault(q.Get("per_page"), 50)
	items := []any{}
	for _, a := range s.cols.assets.List() {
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
	if a, ok := s.findAsset(d["type"], d["value"]); ok {
		writeJSON(w, 200, map[string]any{"asset": a, "duplicate": true})
		return
	}
	rec, err := s.cols.assets.Create(d)
	if err != nil {
		writeRecordError(w, err)
		return
	}
	writeJSON(w, 201, rec)
}

func (s *Server) handleAssetsStats(w http.ResponseWriter, r *http.Request) {
	stats := map[string]any{"total": 0, "by_type": map[string]int{}, "by_risk": map[string]int{}}
	bt := stats["by_type"].(map[string]int)
	br := stats["by_risk"].(map[string]int)
	for _, a := range s.cols.assets.List() {
		stats["total"] = stats["total"].(int) + 1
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
		if _, exists := s.findAsset(it["type"], it["value"]); exists {
			dup++
			continue
		}
		if _, err := s.cols.assets.Create(it); err != nil {
			writeRecordError(w, err)
			return
		}
		created++
	}
	s.Audit("asset_import", fmt.Sprintf("导入资产：新增 %d，重复 %d", created, dup))
	writeJSON(w, 200, map[string]any{"created": created, "duplicates": dup})
}

func (s *Server) handleAssetsExport(w http.ResponseWriter, r *http.Request) {
	items := []any{}
	for _, a := range s.cols.assets.List() {
		items = append(items, a)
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
	if _, err := s.cols.assets.Get(d.Target); err != nil {
		writeJSON(w, 404, map[string]any{"error": "目标资产不存在"})
		return
	}
	// 先在目标记录的读改写里合并来源资产，再删除来源：集合锁内不调用
	// 会再次加锁的方法，删除放到锁外。
	sources := []string{}
	target, err := s.cols.assets.Mutate(d.Target, func(t records.Record) error {
		vidMap := map[string]bool{}
		for _, v := range anySlice(t["vuln_ids"]) {
			vidMap[fmt.Sprint(v)] = true
		}
		for _, sid := range d.Source {
			if sid == d.Target {
				continue
			}
			src, err := s.cols.assets.Get(sid)
			if err != nil {
				continue
			}
			for _, v := range anySlice(src["vuln_ids"]) {
				vidMap[fmt.Sprint(v)] = true
			}
			sources = append(sources, sid)
		}
		t["vuln_ids"] = mapKeys(vidMap)
		return nil
	})
	if err != nil {
		writeRecordError(w, err)
		return
	}
	for _, sid := range sources {
		_ = s.cols.assets.Delete(sid)
	}
	s.Audit("asset_merge", fmt.Sprintf("合并资产 %d 项 → %s", len(sources), d.Target))
	writeJSON(w, 200, map[string]any{"merged": len(sources), "asset": target})
}

func (s *Server) handleAssetLinkVuln(w http.ResponseWriter, r *http.Request) {
	var d struct {
		VulnID string `json:"vuln_id"`
	}
	_ = readJSON(r, &d)
	a, err := s.cols.assets.Mutate(pathValue(r, "aid"), func(a records.Record) error {
		a["vuln_ids"] = dedupAny(append(anySlice(a["vuln_ids"]), d.VulnID))
		return nil
	})
	if err != nil {
		writeRecordError(w, err)
		return
	}
	writeJSON(w, 200, a)
}

func (s *Server) handleAssetLinkScan(w http.ResponseWriter, r *http.Request) {
	var d struct {
		ScanID string `json:"scan_id"`
	}
	_ = readJSON(r, &d)
	a, err := s.cols.assets.Mutate(pathValue(r, "aid"), func(a records.Record) error {
		a["scan_ids"] = dedupAny(append(anySlice(a["scan_ids"]), d.ScanID))
		a["scan_count"] = float64(intNum(a["scan_count"]) + 1)
		a["last_scan"] = nowISO()
		return nil
	})
	if err != nil {
		writeRecordError(w, err)
		return
	}
	writeJSON(w, 200, a)
}

// ── 组件 ───────────────────────────────────────────────────────────
func (s *Server) handleListComponents(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.cols.components.List())
}

func (s *Server) handleCreateComponent(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	rec, err := s.cols.components.Create(d)
	if err != nil {
		writeRecordError(w, err)
		return
	}
	writeJSON(w, 201, rec)
}

func (s *Server) handleComponentsStats(w http.ResponseWriter, r *http.Request) {
	total, withVuln := 0, 0
	byHost := map[string]int{}
	for _, c := range s.cols.components.List() {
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
	sc, ok := s.engine.Snapshot(d.ScanID)
	if !ok {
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
			if existing := s.componentByDedupKey(key); existing != "" {
				if _, err := s.cols.components.Mutate(existing, func(c records.Record) error {
					c["version"] = p.Version
					return nil
				}); err == nil {
					updated++
				}
				continue
			}
			if _, err := s.cols.components.Create(records.Record{
				"name": p.Service, "version": p.Version,
				"host": h.IP, "port": p.Port, "proto": p.Proto,
				"dedup_key": key,
			}); err != nil {
				writeRecordError(w, err)
				return
			}
			created++
		}
	}
	s.Audit("component_extract", fmt.Sprintf("扫描 %s 自动提取组件：新增 %d，更新 %d", d.ScanID, created, updated))
	writeJSON(w, 200, map[string]any{"created": created, "updated": updated})
}

// componentByDedupKey 返回去重键对应的组件 ID；不存在返回空串。
func (s *Server) componentByDedupKey(key string) string {
	for _, c := range s.cols.components.List() {
		if c["dedup_key"] == key {
			return fmt.Sprint(c["id"])
		}
	}
	return ""
}

func (s *Server) handleComponentVulns(w http.ResponseWriter, r *http.Request) {
	cid := pathValue(r, "cid")
	if r.Method == http.MethodPost {
		var d struct {
			VulnID string `json:"vuln_id"`
		}
		_ = readJSON(r, &d)
		if _, err := s.cols.components.Mutate(cid, func(c records.Record) error {
			c["vuln_ids"] = dedupAny(append(anySlice(c["vuln_ids"]), d.VulnID))
			return nil
		}); err != nil {
			writeRecordError(w, err)
			return
		}
	}
	c, err := s.cols.components.Get(cid)
	if err != nil {
		writeRecordError(w, err)
		return
	}
	writeJSON(w, 200, c["vuln_ids"])
}

// ── 工具函数 ───────────────────────────────────────────────────────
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
