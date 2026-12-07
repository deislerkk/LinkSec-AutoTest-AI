package scanner

// v4.4.2 回归：阶段终态必须回写（此前本地副本赋值导致 stages 恒为 running）。
import (
	"testing"
)

func TestStageTerminalStatus(t *testing.T) {
	e := NewEngine()
	sid := e.CreateScan("127.0.0.1", "full_pentest")
	e.RunScan(sid)
	sc := e.GetScan(sid)
	if sc == nil {
		t.Fatal("扫描不存在")
	}
	if len(sc.Stages) == 0 {
		t.Fatal("应记录阶段")
	}
	for _, st := range sc.Stages {
		if st.Status == "running" || st.Status == "" {
			t.Fatalf("阶段 %s 终态未回写（status=%q）", st.ID, st.Status)
		}
		if st.FinishedAt == "" {
			t.Fatalf("阶段 %s 缺完成时间", st.ID)
		}
	}
	// 无工具环境：服务枚举等阶段应标记 skipped 而非 done
	for _, st := range sc.Stages {
		if st.ID == "service_enum" && st.Status != "skipped" {
			t.Logf("提示：service_enum 状态为 %s（本环境无端口开放，依赖具体运行环境）", st.Status)
		}
	}
}
