package httpapi

import (
	"linksec/goserver/internal/gov"
)

// ── 路由注册（projects/chains/knowledge/skills/tasks/notifications）──
func (s *Server) registerProjects(r *gov.Router) {
	r.HandleFunc("GET /api/projects", s.handleListProjects)
	r.HandleFunc("POST /api/projects", s.handleCreateProject)
	r.HandleFunc("GET /api/projects/{pid}", s.handleGetProject)
	r.HandleFunc("PUT /api/projects/{pid}", s.handleUpdateProject)
	r.HandleFunc("DELETE /api/projects/{pid}", s.handleDeleteProject)
	r.HandleFunc("GET /api/projects/{pid}/facts", s.handleProjectFacts)
	r.HandleFunc("PUT /api/projects/{pid}/facts", s.handleProjectFacts)
}

func (s *Server) registerChains(r *gov.Router) {
	r.HandleFunc("GET /api/chains", s.handleListChains)
	r.HandleFunc("POST /api/chains", s.handleCreateChain)
	r.HandleFunc("GET /api/chains/{cid}", s.handleChainOps)
	r.HandleFunc("PUT /api/chains/{cid}", s.handleChainOps)
	r.HandleFunc("DELETE /api/chains/{cid}", s.handleChainOps)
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
	r.HandleFunc("GET /api/knowledge/{kid}", s.handleKnowledgeOps)
	r.HandleFunc("PUT /api/knowledge/{kid}", s.handleKnowledgeOps)
	r.HandleFunc("DELETE /api/knowledge/{kid}", s.handleKnowledgeOps)
	r.HandleFunc("GET /api/skills", s.handleListSkills)
	r.HandleFunc("POST /api/skills", s.handleCreateSkill)
	r.HandleFunc("GET /api/skills/{sid}", s.handleSkillOps)
	r.HandleFunc("PUT /api/skills/{sid}", s.handleSkillOps)
	r.HandleFunc("DELETE /api/skills/{sid}", s.handleSkillOps)
	r.Route("POST /api/skills/{sid}/execute", "skill.exec", s.governed("skill.exec"))
}

func (s *Server) registerTasksNotifications(r *gov.Router) {
	r.HandleFunc("GET /api/tasks", s.handleListTasks)
	r.HandleFunc("POST /api/tasks", s.handleCreateTask)
	r.HandleFunc("GET /api/tasks/{tid}", s.handleTaskOps)
	r.HandleFunc("PUT /api/tasks/{tid}", s.handleTaskOps)
	r.HandleFunc("GET /api/notifications", s.handleListNotifications)
	r.HandleFunc("POST /api/notifications/send", s.handleSendNotification)
}
