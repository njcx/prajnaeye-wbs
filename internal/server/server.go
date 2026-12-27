// Package server exposes the audit service over a small Gin JSON API.
// There is intentionally no frontend: callers create audits, poll status and
// fetch the structured report or tool execution log.
package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"prajnaeye-wbs/internal/audit"
	"prajnaeye-wbs/internal/config"
	"prajnaeye-wbs/internal/tools"
)

// Server wires the Gin router to the audit service.
type Server struct {
	cfg    config.Config
	svc    *audit.Service
	logger *slog.Logger
	engine *gin.Engine
}

// New builds the HTTP server and its routes.
func New(cfg config.Config, svc *audit.Service, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery())
	s := &Server{cfg: cfg, svc: svc, logger: logger, engine: r}
	s.routes()
	return s
}

// Engine returns the underlying Gin engine (for tests).
func (s *Server) Engine() *gin.Engine { return s.engine }

func (s *Server) routes() {
	r := s.engine
	r.GET("/healthz", s.handleHealth)
	api := r.Group("/api/v1")
	{
		api.POST("/audits", s.handleCreateAudit)
		api.GET("/audits", s.handleListAudits)
		api.GET("/audits/:id", s.handleGetAudit)
		api.GET("/audits/:id/report", s.handleGetReport)
		api.GET("/audits/:id/tool-calls", s.handleGetToolCalls)
		api.POST("/audits/:id/cancel", s.handleCancelAudit)
	}
	r.NoRoute(func(c *gin.Context) {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "unknown endpoint " + c.Request.Method + " " + c.Request.URL.Path}})
	})
}

func fail(c *gin.Context, status int, code, message string) {
	c.JSON(status, gin.H{"error": gin.H{"code": code, "message": message}})
}

func (s *Server) handleHealth(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status":        "ok",
		"service":       "prajnaeye-wbs",
		"joern_enabled": s.cfg.Joern.Enabled(),
		"joern_home":    s.cfg.Joern.Home,
		"llm_model":     s.cfg.LLM.Model,
		"time":          time.Now(),
	})
}

func (s *Server) handleCreateAudit(c *gin.Context) {
	var req audit.Request
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_request", "invalid JSON body: "+err.Error())
		return
	}
	a, err := s.svc.Start(c.Request.Context(), req)
	if err != nil {
		code := "start_failed"
		status := http.StatusInternalServerError
		if req.Repo == "" {
			status = http.StatusBadRequest
			code = "invalid_request"
		}
		fail(c, status, code, err.Error())
		return
	}
	c.JSON(http.StatusAccepted, gin.H{
		"audit_id": a.ID,
		"status":   a.Status,
		"message":  "audit started; poll GET /api/v1/audits/" + a.ID,
	})
}

func (s *Server) handleListAudits(c *gin.Context) {
	all := s.svc.List()
	summaries := make([]audit.Audit, 0, len(all))
	for _, a := range all {
		copyA := a
		copyA.Report = nil // keep the list light; fetch /report for full detail
		summaries = append(summaries, copyA)
	}
	c.JSON(http.StatusOK, gin.H{"audits": summaries, "count": len(summaries)})
}

func (s *Server) handleGetAudit(c *gin.Context) {
	a, ok := s.svc.Get(c.Param("id"))
	if !ok {
		fail(c, http.StatusNotFound, "not_found", "audit not found")
		return
	}
	c.JSON(http.StatusOK, a)
}

func (s *Server) handleGetReport(c *gin.Context) {
	a, ok := s.svc.Get(c.Param("id"))
	if !ok {
		fail(c, http.StatusNotFound, "not_found", "audit not found")
		return
	}
	if a.Report == nil {
		fail(c, http.StatusConflict, "not_ready", "audit has not produced a report yet; status="+string(a.Status))
		return
	}
	c.JSON(http.StatusOK, a.Report)
}

func (s *Server) handleGetToolCalls(c *gin.Context) {
	recs, ok := s.svc.ToolCalls(c.Param("id"))
	if !ok {
		fail(c, http.StatusNotFound, "not_found", "audit not found")
		return
	}
	if recs == nil {
		recs = []tools.CallRecord{}
	}
	c.JSON(http.StatusOK, gin.H{"tool_calls": recs, "count": len(recs)})
}

func (s *Server) handleCancelAudit(c *gin.Context) {
	if !s.svc.Cancel(c.Param("id")) {
		fail(c, http.StatusNotFound, "not_found", "audit not found")
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"cancelled": true})
}

// Run serves HTTP until ctx is cancelled, then shuts down gracefully.
func (s *Server) Run(ctx context.Context) error {
	srv := &http.Server{Addr: s.cfg.ListenAddr, Handler: s.engine, ReadHeaderTimeout: 10 * time.Second}
	errCh := make(chan error, 1)
	go func() {
		s.logger.Info("prajnaeye-wbs server listening", "addr", s.cfg.ListenAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}
