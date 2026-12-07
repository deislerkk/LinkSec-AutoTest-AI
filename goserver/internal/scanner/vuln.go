package scanner

import (
	"errors"
	"math"
	"sort"

	"linksec/goserver/internal/model"
)

var (
	// ErrNoVuln 表示漏洞不存在。
	ErrNoVuln = errors.New("scanner: 漏洞不存在")
	// ErrBadVulnStatus 表示漏洞状态不在允许集合内。
	ErrBadVulnStatus = errors.New("scanner: 非法漏洞状态")
)

// vulnStatuses 是漏洞状态机允许的状态。
var vulnStatuses = map[string]bool{
	"detected": true, "confirmed": true, "exploited": true, "remediated": true,
}

// riskScore 对齐 Python 版：最高分 * 0.6 + 平均分 * 0.4，保留一位小数。
func riskScore(vulns []model.Vuln) float64 {
	if len(vulns) == 0 {
		return 0
	}
	var mx, sum float64
	for _, v := range vulns {
		if v.CVSS > mx {
			mx = v.CVSS
		}
		sum += v.CVSS
	}
	return math.Round((mx*0.6+(sum/float64(len(vulns)))*0.4)*10) / 10
}

// sortVulns 按 ID 排序，让 API 输出与创建顺序一致（map 迭代顺序是随机的）。
func sortVulns(vulns []model.Vuln) {
	sort.Slice(vulns, func(i, j int) bool { return vulns[i].ID < vulns[j].ID })
}
