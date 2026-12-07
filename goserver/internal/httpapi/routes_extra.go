package httpapi

import (
	"linksec/goserver/internal/gov"
)

// ── 路由注册（projects/chains/knowledge/skills/tasks/notifications）──
func (s *Server) registerProjects(r *gov.Router) {
	ops := recordOps(s.cols.projects, "pid")
	r.HandleFunc("GET /api/projects", s.handleListProjects)
	r.HandleFunc("POST /api/projects", s.handleCreateProject)
	r.HandleFunc("GET /api/projects/{pid}", ops)
	r.HandleFunc("PUT /api/projects/{pid}", ops)
	r.HandleFunc("DELETE /api/projects/{pid}", ops)
	r.HandleFunc("GET /api/projects/{pid}/facts", s.handleProjectFacts)
	r.HandleFunc("PUT /api/projects/{pid}/facts", s.handleProjectFacts)
}

func (s *Server) registerChains(r *gov.Router) {
	ops := recordOps(s.cols.chains, "cid")
	r.HandleFunc("GET /api/chains", s.handleListChains)
	r.HandleFunc("POST /api/chains", s.handleCreateChain)
	r.HandleFunc("GET /api/chains/{cid}", ops)
	r.HandleFunc("PUT /api/chains/{cid}", ops)
	r.HandleFunc("DELETE /api/chains/{cid}", ops)
	r.HandleFunc("POST /api/chains/auto-build", s.handleChainAutoBuild)
	r.HandleFunc("POST /api/chains/{cid}/ai-analyze", s.handleChainAIAnalyze)
	r.HandleFunc("GET /api/chains/{cid}/graph", s.handleChainGraph)
	r.HandleFunc("POST /api/chains/{cid}/steps", s.handleChainSteps)
	r.HandleFunc("PUT /api/chains/{cid}/steps/{idx}", s.handleChainStepPut)
}

func (s *Server) registerKnowledgeSkills(r *gov.Router) {
	r.HandleFunc("GET /api/knowledge", s.handleListKnowledge)
	r.HandleFunc("POST /api/knowledge", s.handleCreateKnowledge)
	r.HandleFunc("POST /api/knowledge/search", s.handleKnowledgeSearch)
	knowledgeOps := recordOps(s.cols.knowledge, "kid")
	r.HandleFunc("GET /api/knowledge/{kid}", knowledgeOps)
	r.HandleFunc("PUT /api/knowledge/{kid}", knowledgeOps)
	r.HandleFunc("DELETE /api/knowledge/{kid}", knowledgeOps)
	r.HandleFunc("GET /api/skills", s.handleListSkills)
	r.HandleFunc("POST /api/skills", s.handleCreateSkill)
	skillOps := recordOps(s.cols.skills, "sid")
	r.HandleFunc("GET /api/skills/{sid}", skillOps)
	r.HandleFunc("PUT /api/skills/{sid}", skillOps)
	r.HandleFunc("DELETE /api/skills/{sid}", skillOps)
	r.Route("POST /api/skills/{sid}/execute", "skill.exec", s.governed("skill.exec"))
}

func (s *Server) registerTasksNotifications(r *gov.Router) {
	r.HandleFunc("GET /api/tasks", s.handleListTasks)
	r.HandleFunc("POST /api/tasks", s.handleCreateTask)
	taskOps := recordOps(s.cols.tasks, "tid")
	r.HandleFunc("GET /api/tasks/{tid}", taskOps)
	r.HandleFunc("PUT /api/tasks/{tid}", taskOps)
	r.HandleFunc("GET /api/notifications", s.handleListNotifications)
	r.HandleFunc("POST /api/notifications/send", s.handleSendNotification)
}
