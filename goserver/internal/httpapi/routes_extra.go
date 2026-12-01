package httpapi

import "net/http"

// ── 路由注册（projects/chains/knowledge/skills/tasks/notifications）──
func (s *Server) registerProjects(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/projects", s.handleListProjects)
	mux.HandleFunc("POST /api/projects", s.handleCreateProject)
	mux.HandleFunc("GET /api/projects/{pid}", s.handleGetProject)
	mux.HandleFunc("PUT /api/projects/{pid}", s.handleUpdateProject)
	mux.HandleFunc("DELETE /api/projects/{pid}", s.handleDeleteProject)
	mux.HandleFunc("GET /api/projects/{pid}/facts", s.handleProjectFacts)
	mux.HandleFunc("PUT /api/projects/{pid}/facts", s.handleProjectFacts)
}

func (s *Server) registerChains(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/chains", s.handleListChains)
	mux.HandleFunc("POST /api/chains", s.handleCreateChain)
	mux.HandleFunc("GET /api/chains/{cid}", s.handleChainOps)
	mux.HandleFunc("PUT /api/chains/{cid}", s.handleChainOps)
	mux.HandleFunc("DELETE /api/chains/{cid}", s.handleChainOps)
	mux.HandleFunc("POST /api/chains/auto-build", s.handleChainAutoBuild)
	mux.HandleFunc("GET /api/chains/{cid}/graph", s.handleChainGraph)
	mux.HandleFunc("POST /api/chains/{cid}/steps", s.handleChainSteps)
	mux.HandleFunc("PUT /api/chains/{cid}/steps/{idx}", s.handleChainStepPut)
}

func (s *Server) registerKnowledgeSkills(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/knowledge", s.handleListKnowledge)
	mux.HandleFunc("POST /api/knowledge", s.handleCreateKnowledge)
	mux.HandleFunc("POST /api/knowledge/search", s.handleKnowledgeSearch)
	mux.HandleFunc("GET /api/knowledge/{kid}", s.handleKnowledgeOps)
	mux.HandleFunc("PUT /api/knowledge/{kid}", s.handleKnowledgeOps)
	mux.HandleFunc("DELETE /api/knowledge/{kid}", s.handleKnowledgeOps)
	mux.HandleFunc("GET /api/skills", s.handleListSkills)
	mux.HandleFunc("POST /api/skills", s.handleCreateSkill)
	mux.HandleFunc("GET /api/skills/{sid}", s.handleSkillOps)
	mux.HandleFunc("PUT /api/skills/{sid}", s.handleSkillOps)
	mux.HandleFunc("DELETE /api/skills/{sid}", s.handleSkillOps)
	mux.HandleFunc("POST /api/skills/{sid}/execute", s.approvalMW("技能包执行")(s.handleSkillExecute))
}

func (s *Server) registerTasksNotifications(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tasks", s.handleListTasks)
	mux.HandleFunc("POST /api/tasks", s.handleCreateTask)
	mux.HandleFunc("GET /api/tasks/{tid}", s.handleTaskOps)
	mux.HandleFunc("PUT /api/tasks/{tid}", s.handleTaskOps)
	mux.HandleFunc("GET /api/notifications", s.handleListNotifications)
	mux.HandleFunc("POST /api/notifications/send", s.handleSendNotification)
}
