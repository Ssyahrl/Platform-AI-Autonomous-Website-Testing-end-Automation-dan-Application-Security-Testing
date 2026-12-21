// Package httpapi wires the Chi HTTP router, middleware stack, /healthz probe,
// /api/v1 versioning root, and graceful HTTP server lifecycle for SENTRIQ.
package httpapi

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/sentriq/sentriq/apps/api/internal/auth"
	"github.com/sentriq/sentriq/apps/api/internal/config"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/version"
)

const (
	serviceName        = "sentriq-control-plane"
	healthDBPingTimout = 2 * time.Second
)

// HealthResponse defines the non-sensitive JSON payload returned by GET /healthz.
type HealthResponse struct {
	Status    string `json:"status"`
	Service   string `json:"service"`
	Version   string `json:"version"`
	Timestamp string `json:"timestamp"`
}

// ErrorDetail re-exports httpx.ErrorDetail for package callers and tests.
type ErrorDetail = httpx.ErrorDetail

// ErrorResponse re-exports httpx.ErrorResponse for package callers and tests.
type ErrorResponse = httpx.ErrorResponse

// Dependencies bundles optional domain services wired into the HTTP router.
type Dependencies struct {
	DB                     *sql.DB
	AuthSvc                *auth.Service
	AuthHandler            *handlers.AuthHandler
	AuditHandler           *handlers.AuditHandler
	ProjectHandler         *handlers.ProjectHandler
	TargetHandler          *handlers.TargetHandler
	ScopeHandler           *handlers.ScopeHandler
	TargetAccountHandler   *handlers.TargetAccountHandler
	AIModelHandler         *handlers.AIModelHandler
	FeatureHandler         *handlers.FeatureHandler
	ExplorationHandler     *handlers.ExplorationHandler
	PlanHandler            *handlers.PlanHandler
	TestCaseHandler        *handlers.TestCaseHandler
	ApprovalHandler        *handlers.ApprovalHandler
	ExecutionHandler       *handlers.ExecutionHandler
	EvidenceHandler        *handlers.EvidenceHandler
	DefectHandler          *handlers.DefectHandler
	SecurityFindingHandler *handlers.SecurityFindingHandler
	SourceAuditHandler     *handlers.SourceAuditHandler
	ReportHandler          *handlers.ReportHandler
	WorkerTokenVerifier    *execution.WorkerTokenVerifier
	WorkerIngestHandler    *handlers.WorkerIngestHandler
}

// NewRouter builds the main Chi router without external dependencies (bootstrap/test mode).
func NewRouter(cfg config.Config, logger *slog.Logger) chi.Router {
	return NewRouterWithDeps(cfg, logger, Dependencies{})
}

// NewRouterWithDeps builds the main Chi router with middleware, /healthz, and
// wired /api/v1 domain routes.
func NewRouterWithDeps(cfg config.Config, logger *slog.Logger, deps Dependencies) chi.Router {
	if logger == nil {
		logger = slog.Default()
	}

	if deps.ExecutionHandler != nil {
		deps.ExecutionHandler.SetWebSocketOriginPolicy(cfg.AllowedOrigins, cfg.CookieSecure)
	}

	r := chi.NewRouter()
	r.Use(chimw.RequestID)
	r.Use(propagateRequestIDHeader)
	r.Use(securityHeaders)
	r.Use(requestLogger(logger))
	r.Use(jsonRecoverer(logger))

	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Endpoint not found", nil)
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		httpx.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "HTTP method is not allowed for this route", nil)
	})

	// Root health check (outside /api/v1 per architecture baseline), bounded by RequestTimeout.
	r.With(chimw.Timeout(cfg.RequestTimeout)).Get("/healthz", handleHealthz(deps.DB))

	// API v1 versioned router boundary.
	r.Route("/api/v1", func(v1 chi.Router) {
		v1.Use(middleware.RequireCSRFOrigin(cfg.AllowedOrigins, cfg.CookieSecure))

		v1.NotFound(func(w http.ResponseWriter, r *http.Request) {
			httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "API v1 endpoint not implemented or not found", nil)
		})
		v1.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
			httpx.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "HTTP method is not allowed for this API v1 route", nil)
		})

		// Non-streaming REST endpoints inherit cfg.RequestTimeout.
		v1.Group(func(rest chi.Router) {
			rest.Use(chimw.Timeout(cfg.RequestTimeout))

			if deps.AuthHandler != nil && deps.AuthSvc != nil {
				rest.Route("/auth", func(authRouter chi.Router) {
					authRouter.Post("/login", deps.AuthHandler.HandleLogin)
					authRouter.Post("/refresh", deps.AuthHandler.HandleRefresh)
					authRouter.Post("/accept-invitation", deps.AuthHandler.HandleAcceptInvitation)

					authRouter.Group(func(protected chi.Router) {
						protected.Use(middleware.RequireAuth(deps.AuthSvc))
						protected.Post("/logout", deps.AuthHandler.HandleLogout)
						protected.Get("/me", deps.AuthHandler.HandleMe)
						protected.Post("/invitations", deps.AuthHandler.HandleCreateInvitation)
					})
				})
			}

			if deps.AuditHandler != nil && deps.AuthSvc != nil {
				rest.Group(func(protected chi.Router) {
					protected.Use(middleware.RequireAuth(deps.AuthSvc))
					protected.Get("/audit-logs", deps.AuditHandler.HandleListAuditLogs)
				})
			}

			if deps.ProjectHandler != nil && deps.AuthSvc != nil {
				rest.Group(func(projectsRouter chi.Router) {
					projectsRouter.Use(middleware.RequireAuth(deps.AuthSvc))
					projectsRouter.Get("/projects", deps.ProjectHandler.HandleList)
					projectsRouter.Post("/projects", deps.ProjectHandler.HandleCreate)

					projectsRouter.Group(func(item chi.Router) {
						item.Use(deps.ProjectHandler.RequireValidProjectID)
						item.Use(middleware.RequireResourceOwner(deps.ProjectHandler.LookupOwner, middleware.OwnershipPolicy{
							HideExistenceOnForbidden: false,
						}))
						item.Get("/projects/{projectId}", deps.ProjectHandler.HandleGetDetail)
						item.Patch("/projects/{projectId}", deps.ProjectHandler.HandleUpdate)
						item.Post("/projects/{projectId}/archive", deps.ProjectHandler.HandleArchive)
						if deps.TargetHandler != nil {
							item.Get("/projects/{projectId}/targets", deps.TargetHandler.HandleList)
							item.Post("/projects/{projectId}/targets", deps.TargetHandler.HandleCreate)
						}
						if deps.TargetAccountHandler != nil {
							item.Get("/projects/{projectId}/test-email-provider", deps.TargetAccountHandler.HandleGetEmailProvider)
							item.Put("/projects/{projectId}/test-email-provider", deps.TargetAccountHandler.HandleUpsertEmailProvider)
							item.Post("/projects/{projectId}/test-email-provider/test", deps.TargetAccountHandler.HandleTestEmailProvider)
							item.Delete("/projects/{projectId}/test-email-provider", deps.TargetAccountHandler.HandleDeleteEmailProvider)
							item.Get("/projects/{projectId}/target-accounts", deps.TargetAccountHandler.HandleListAccounts)
						}
						if deps.FeatureHandler != nil {
							item.Get("/projects/{projectId}/features", deps.FeatureHandler.HandleList)
							item.Post("/projects/{projectId}/features", deps.FeatureHandler.HandleCreate)
						}
						if deps.ExplorationHandler != nil {
							item.Get("/projects/{projectId}/explorations", deps.ExplorationHandler.HandleList)
						}
						if deps.PlanHandler != nil {
							item.Get("/projects/{projectId}/test-plans", deps.PlanHandler.HandleList)
							item.Post("/projects/{projectId}/test-plans", deps.PlanHandler.HandleCreate)
							item.Post("/projects/{projectId}/automation/plans", deps.PlanHandler.HandleCreateAutomation)
							item.Post("/projects/{projectId}/security/plans", deps.PlanHandler.HandleCreateSecurity)
							item.Post("/projects/{projectId}/source-audit/plans", deps.PlanHandler.HandleCreateSourceAudit)
						}
						if deps.TestCaseHandler != nil {
							item.Get("/projects/{projectId}/test-cases", deps.TestCaseHandler.HandleList)
							item.Post("/projects/{projectId}/test-cases", deps.TestCaseHandler.HandleCreate)
							item.Get("/projects/{projectId}/test-cases/export", deps.TestCaseHandler.HandleExport)
						}
						if deps.DefectHandler != nil {
							item.Get("/projects/{projectId}/defects", deps.DefectHandler.HandleList)
							item.Post("/projects/{projectId}/defects", deps.DefectHandler.HandleCreateManual)
							item.Get("/projects/{projectId}/defects/export", deps.DefectHandler.HandleExport)
						}
						if deps.SecurityFindingHandler != nil {
							item.Get("/projects/{projectId}/security-findings", deps.SecurityFindingHandler.HandleList)
							item.Get("/projects/{projectId}/security-findings/export", deps.SecurityFindingHandler.HandleExport)
						}
						if deps.SourceAuditHandler != nil {
							item.Get("/projects/{projectId}/source-audit-findings", deps.SourceAuditHandler.HandleList)
							item.Get("/projects/{projectId}/source-audit-findings/export", deps.SourceAuditHandler.HandleExport)
						}
						if deps.ReportHandler != nil {
							item.Get("/projects/{projectId}/reports", deps.ReportHandler.HandleList)
							item.Post("/projects/{projectId}/reports", deps.ReportHandler.HandleCreate)
						}
					})
				})
			}

			if deps.TargetHandler != nil && deps.AuthSvc != nil {
				rest.Group(func(targetsRouter chi.Router) {
					targetsRouter.Use(middleware.RequireAuth(deps.AuthSvc))
					targetsRouter.Use(deps.TargetHandler.RequireValidTargetID)
					targetsRouter.Use(middleware.RequireResourceOwner(deps.TargetHandler.LookupOwner, middleware.OwnershipPolicy{
						HideExistenceOnForbidden: false,
					}))
					targetsRouter.Patch("/targets/{targetId}", deps.TargetHandler.HandleUpdate)
					targetsRouter.Delete("/targets/{targetId}", deps.TargetHandler.HandleDelete)
					targetsRouter.Post("/targets/{targetId}/validate", deps.TargetHandler.HandleValidate)
					if deps.ScopeHandler != nil {
						targetsRouter.Get("/targets/{targetId}/scope", deps.ScopeHandler.HandleGet)
						targetsRouter.Put("/targets/{targetId}/scope", deps.ScopeHandler.HandleUpdate)
					}
					if deps.TargetAccountHandler != nil {
						targetsRouter.Post("/targets/{targetId}/accounts", deps.TargetAccountHandler.HandleCreateAccount)
						targetsRouter.Post("/targets/{targetId}/accounts/register-auto", deps.TargetAccountHandler.HandleRequestAutoRegister)
					}
				})
			}

			if deps.TargetAccountHandler != nil && deps.AuthSvc != nil {
				rest.Group(func(accountsRouter chi.Router) {
					accountsRouter.Use(middleware.RequireAuth(deps.AuthSvc))
					accountsRouter.Use(deps.TargetAccountHandler.RequireValidAccountID)
					accountsRouter.Use(middleware.RequireResourceOwner(deps.TargetAccountHandler.LookupAccountOwner, middleware.OwnershipPolicy{
						HideExistenceOnForbidden: false,
					}))
					accountsRouter.Patch("/target-accounts/{accountId}", deps.TargetAccountHandler.HandleUpdateAccount)
					accountsRouter.Post("/target-accounts/{accountId}/test", deps.TargetAccountHandler.HandleTestAccount)
					accountsRouter.Post("/target-accounts/{accountId}/revoke", deps.TargetAccountHandler.HandleRevokeAccount)
					accountsRouter.Delete("/target-accounts/{accountId}", deps.TargetAccountHandler.HandleDeleteAccount)
				})
			}

			if deps.FeatureHandler != nil && deps.AuthSvc != nil {
				rest.Group(func(featuresRouter chi.Router) {
					featuresRouter.Use(middleware.RequireAuth(deps.AuthSvc))
					featuresRouter.Use(deps.FeatureHandler.RequireValidFeatureID)
					featuresRouter.Use(middleware.RequireResourceOwner(deps.FeatureHandler.LookupOwner, middleware.OwnershipPolicy{
						HideExistenceOnForbidden: false,
					}))
					featuresRouter.Get("/features/{featureId}", deps.FeatureHandler.HandleGetDetail)
					featuresRouter.Patch("/features/{featureId}", deps.FeatureHandler.HandleUpdate)
					featuresRouter.Delete("/features/{featureId}", deps.FeatureHandler.HandleDelete)
				})
			}

			if deps.ExplorationHandler != nil && deps.AuthSvc != nil {
				rest.Group(func(expRouter chi.Router) {
					expRouter.Use(middleware.RequireAuth(deps.AuthSvc))
					expRouter.Use(deps.ExplorationHandler.RequireValidExplorationID)
					expRouter.Use(middleware.RequireResourceOwner(deps.ExplorationHandler.LookupOwner, middleware.OwnershipPolicy{
						HideExistenceOnForbidden: false,
					}))
					expRouter.Get("/explorations/{explorationId}", deps.ExplorationHandler.HandleGetDetail)
					expRouter.Get("/explorations/{explorationId}/observations", deps.ExplorationHandler.HandleListObservations)
					expRouter.Get("/explorations/{explorationId}/inventory", deps.ExplorationHandler.HandleGetInventoryOverview)
					expRouter.Get("/explorations/{explorationId}/inventory/pages", deps.ExplorationHandler.HandleListInventoryPages)
					expRouter.Get("/explorations/{explorationId}/inventory/elements", deps.ExplorationHandler.HandleListInventoryElements)
					expRouter.Get("/explorations/{explorationId}/inventory/links", deps.ExplorationHandler.HandleListInventoryLinks)
					expRouter.Get("/explorations/{explorationId}/inventory/receipt", deps.ExplorationHandler.HandleGetInventoryReceipt)
				})
			}

			if deps.PlanHandler != nil && deps.AuthSvc != nil {
				rest.Group(func(plansRouter chi.Router) {
					plansRouter.Use(middleware.RequireAuth(deps.AuthSvc))
					plansRouter.Use(deps.PlanHandler.RequireValidPlanID)
					plansRouter.Use(middleware.RequireResourceOwner(deps.PlanHandler.LookupOwner, middleware.OwnershipPolicy{
						HideExistenceOnForbidden: false,
					}))
					plansRouter.Get("/test-plans/{planId}", deps.PlanHandler.HandleGetDetail)
					plansRouter.Patch("/test-plans/{planId}", deps.PlanHandler.HandleUpdate)
					plansRouter.Delete("/test-plans/{planId}", deps.PlanHandler.HandleDelete)
					if deps.ApprovalHandler != nil {
						plansRouter.Post("/test-plans/{planId}/approvals", deps.ApprovalHandler.HandleRequestForPlan)
					}
				})
			}

			if deps.ApprovalHandler != nil && deps.AuthSvc != nil {
				rest.Group(func(approvalsRouter chi.Router) {
					approvalsRouter.Use(middleware.RequireAuth(deps.AuthSvc))
					approvalsRouter.Get("/approvals", deps.ApprovalHandler.HandleList)

					approvalsRouter.Group(func(item chi.Router) {
						item.Use(deps.ApprovalHandler.RequireValidApprovalID)
						item.Use(middleware.RequireResourceOwner(deps.ApprovalHandler.LookupOwner, middleware.OwnershipPolicy{
							HideExistenceOnForbidden: false,
						}))
						item.Get("/approvals/{approvalId}", deps.ApprovalHandler.HandleGetDetail)
						item.Post("/approvals/{approvalId}/approve", deps.ApprovalHandler.HandleApprove)
						item.Post("/approvals/{approvalId}/reject", deps.ApprovalHandler.HandleReject)
						if deps.ExecutionHandler != nil {
							item.Post("/approvals/{approvalId}/execute", deps.ExecutionHandler.HandleExecute)
						}
					})
				})
			}

			if deps.ExecutionHandler != nil && deps.AuthSvc != nil {
				rest.Group(func(execRouter chi.Router) {
					execRouter.Use(middleware.RequireAuth(deps.AuthSvc))
					execRouter.Get("/executions", deps.ExecutionHandler.HandleList)

					execRouter.Group(func(item chi.Router) {
						item.Use(deps.ExecutionHandler.RequireValidExecutionID)
						item.Use(middleware.RequireResourceOwner(deps.ExecutionHandler.LookupOwner, middleware.OwnershipPolicy{
							HideExistenceOnForbidden: false,
						}))
						item.Get("/executions/{executionId}", deps.ExecutionHandler.HandleGetDetail)
						item.Get("/executions/{executionId}/steps", deps.ExecutionHandler.HandleSteps)
						item.Post("/executions/{executionId}/retry", deps.ExecutionHandler.HandleRetry)
						item.Post("/executions/{executionId}/cancel", deps.ExecutionHandler.HandleCancel)
						if deps.EvidenceHandler != nil {
							item.Get("/executions/{executionId}/evidence", deps.EvidenceHandler.HandleListForExecution)
						}
					})
				})
			}

			if deps.EvidenceHandler != nil && deps.AuthSvc != nil {
				rest.Group(func(evRouter chi.Router) {
					evRouter.Use(middleware.RequireAuth(deps.AuthSvc))
					evRouter.Use(deps.EvidenceHandler.RequireValidEvidenceID)
					evRouter.Use(middleware.RequireResourceOwner(deps.EvidenceHandler.LookupOwner, middleware.OwnershipPolicy{
						HideExistenceOnForbidden: false,
					}))
					evRouter.Get("/evidence/{evidenceId}/download", deps.EvidenceHandler.HandleDownload)
					evRouter.Post("/evidence/{evidenceId}/link", deps.EvidenceHandler.HandleLinkFinding)
				})
			}

			if deps.DefectHandler != nil && deps.AuthSvc != nil {
				rest.Group(func(defRouter chi.Router) {
					defRouter.Use(middleware.RequireAuth(deps.AuthSvc))
					defRouter.Use(deps.DefectHandler.RequireValidDefectID)
					defRouter.Use(middleware.RequireResourceOwner(deps.DefectHandler.LookupOwner, middleware.OwnershipPolicy{
						HideExistenceOnForbidden: false,
					}))
					defRouter.Get("/defects/{defectId}", deps.DefectHandler.HandleGetDetail)
					defRouter.Patch("/defects/{defectId}", deps.DefectHandler.HandleUpdate)
				})
			}

			if deps.SecurityFindingHandler != nil && deps.AuthSvc != nil {
				rest.Group(func(secRouter chi.Router) {
					secRouter.Use(middleware.RequireAuth(deps.AuthSvc))
					secRouter.Use(deps.SecurityFindingHandler.RequireValidFindingID)
					secRouter.Use(middleware.RequireResourceOwner(deps.SecurityFindingHandler.LookupOwner, middleware.OwnershipPolicy{
						HideExistenceOnForbidden: false,
					}))
					secRouter.Get("/security-findings/{findingId}", deps.SecurityFindingHandler.HandleGetDetail)
					secRouter.Patch("/security-findings/{findingId}", deps.SecurityFindingHandler.HandleUpdate)
				})
			}

			if deps.SourceAuditHandler != nil && deps.AuthSvc != nil {
				rest.Group(func(saRouter chi.Router) {
					saRouter.Use(middleware.RequireAuth(deps.AuthSvc))
					saRouter.Use(deps.SourceAuditHandler.RequireValidFindingID)
					saRouter.Use(middleware.RequireResourceOwner(deps.SourceAuditHandler.LookupOwner, middleware.OwnershipPolicy{
						HideExistenceOnForbidden: false,
					}))
					saRouter.Get("/source-audit-findings/{findingId}", deps.SourceAuditHandler.HandleGetDetail)
					saRouter.Patch("/source-audit-findings/{findingId}", deps.SourceAuditHandler.HandleUpdate)
				})
			}

			if deps.ReportHandler != nil && deps.AuthSvc != nil {
				rest.Group(func(repRouter chi.Router) {
					repRouter.Use(middleware.RequireAuth(deps.AuthSvc))
					repRouter.Use(deps.ReportHandler.RequireValidReportID)
					repRouter.Use(middleware.RequireResourceOwner(deps.ReportHandler.LookupOwner, middleware.OwnershipPolicy{
						HideExistenceOnForbidden: false,
					}))
					repRouter.Get("/reports/{reportId}", deps.ReportHandler.HandleGetDetail)
					repRouter.Get("/reports/{reportId}/export", deps.ReportHandler.HandleExport)
				})
			}

			if deps.WorkerIngestHandler != nil && deps.WorkerTokenVerifier != nil {
				rest.Group(func(workerRouter chi.Router) {
					workerRouter.Use(middleware.RequireWorkerAuth(deps.WorkerTokenVerifier, nil))
					workerRouter.Use(middleware.RequireWorkerExecutionMatch)
					workerRouter.Post("/internal/executions/{executionId}/token/renew", deps.WorkerIngestHandler.HandleRenewToken)
					workerRouter.Post("/internal/executions/{executionId}/evidence", deps.WorkerIngestHandler.HandleStageEvidence)
					workerRouter.Post("/internal/executions/{executionId}/result", deps.WorkerIngestHandler.HandleIngestResult)
				})
			}

			if deps.TestCaseHandler != nil && deps.AuthSvc != nil {
				rest.Group(func(tcRouter chi.Router) {
					tcRouter.Use(middleware.RequireAuth(deps.AuthSvc))
					tcRouter.Use(deps.TestCaseHandler.RequireValidTestCaseID)
					tcRouter.Use(middleware.RequireResourceOwner(deps.TestCaseHandler.LookupOwner, middleware.OwnershipPolicy{
						HideExistenceOnForbidden: false,
					}))
					tcRouter.Get("/test-cases/{testCaseId}", deps.TestCaseHandler.HandleGetDetail)
					tcRouter.Patch("/test-cases/{testCaseId}", deps.TestCaseHandler.HandleUpdate)
					tcRouter.Delete("/test-cases/{testCaseId}", deps.TestCaseHandler.HandleDelete)
					tcRouter.Post("/test-cases/{testCaseId}/review", deps.TestCaseHandler.HandleReview)
					tcRouter.Post("/test-cases/{testCaseId}/enable", deps.TestCaseHandler.HandleEnable)
					tcRouter.Post("/test-cases/{testCaseId}/disable", deps.TestCaseHandler.HandleDisable)
				})
			}

			if deps.AIModelHandler != nil && deps.AuthSvc != nil {
				rest.Group(func(aiRouter chi.Router) {
					aiRouter.Use(middleware.RequireAuth(deps.AuthSvc))
					aiRouter.Get("/settings/ai-models", deps.AIModelHandler.HandleList)
					aiRouter.Post("/settings/ai-models", deps.AIModelHandler.HandleCreate)

					aiRouter.Group(func(item chi.Router) {
						item.Use(deps.AIModelHandler.RequireValidConfigID)
						item.Use(middleware.RequireResourceOwner(deps.AIModelHandler.LookupConfigOwner, middleware.OwnershipPolicy{
							HideExistenceOnForbidden: false,
						}))
						item.Patch("/settings/ai-models/{configId}", deps.AIModelHandler.HandleUpdate)
						item.Delete("/settings/ai-models/{configId}", deps.AIModelHandler.HandleDelete)
						item.Post("/settings/ai-models/{configId}/test", deps.AIModelHandler.HandleTest)
					})
				})
			}
		})

		// Long-lived SSE execution event stream bypasses cfg.RequestTimeout;
		// Handler additionally clears net/http WriteTimeout via ResponseController.
		if deps.ExecutionHandler != nil && deps.AuthSvc != nil {
			v1.Group(func(sseRouter chi.Router) {
				sseRouter.Use(middleware.RequireAuth(deps.AuthSvc))
				sseRouter.Use(deps.ExecutionHandler.RequireValidExecutionID)
				sseRouter.Use(middleware.RequireResourceOwner(deps.ExecutionHandler.LookupOwner, middleware.OwnershipPolicy{
					HideExistenceOnForbidden: false,
				}))
				sseRouter.Get("/executions/{executionId}/events", deps.ExecutionHandler.HandleEvents)
				sseRouter.With(middleware.RequireWebSocketOrigin(cfg.AllowedOrigins, cfg.CookieSecure)).
					Get("/executions/{executionId}/live", deps.ExecutionHandler.HandleLive)
			})
		}
	})

	return r
}

func handleHealthz(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		status := "ok"
		httpStatus := http.StatusOK

		if db != nil {
			pingCtx, cancel := context.WithTimeout(r.Context(), healthDBPingTimout)
			err := db.PingContext(pingCtx)
			cancel()
			if err != nil {
				status = "degraded"
				httpStatus = http.StatusServiceUnavailable
			}
		}

		payload := HealthResponse{
			Status:    status,
			Service:   serviceName,
			Version:   version.Version,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		}
		httpx.WriteJSON(w, httpStatus, payload)
	}
}

func propagateRequestIDHeader(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reqID := chimw.GetReqID(r.Context()); reqID != "" {
			w.Header().Set("X-Request-ID", reqID)
		}
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func requestLogger(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			ww := chimw.NewWrapResponseWriter(w, r.ProtoMajor)
			next.ServeHTTP(ww, r)

			status := ww.Status()
			if status == 0 {
				status = http.StatusOK
			}
			// Never log headers (Cookie/Authorization), query parameters, or request bodies.
			logger.Info("http_request",
				slog.String("request_id", chimw.GetReqID(r.Context())),
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
				slog.Int("status", status),
				slog.Int("bytes", ww.BytesWritten()),
				slog.Duration("duration", time.Since(start)),
			)
		})
	}
}

func jsonRecoverer(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					logger.Error("http_panic_recovered",
						slog.String("request_id", chimw.GetReqID(r.Context())),
						slog.String("method", r.Method),
						slog.String("path", r.URL.Path),
					)
					httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "An unexpected internal error occurred", nil)
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}
