package exploration

import (
	"context"
	"errors"

	"github.com/sentriq/sentriq/apps/api/internal/project"
)

// Service enforces project ownership and input validation for read-only exploration endpoints.
type Service struct {
	repo *Repository
}

// NewService constructs a read-only exploration Service.
func NewService(repo *Repository) (*Service, error) {
	if repo == nil {
		return nil, errors.New("exploration: repository must not be nil")
	}
	return &Service{repo: repo}, nil
}

// LookupExplorationOwnerID returns the owning project's user UUID for explorationID.
func (s *Service) LookupExplorationOwnerID(ctx context.Context, rawExplorationID string) (string, error) {
	return s.repo.GetExplorationOwnerID(ctx, rawExplorationID)
}

// List returns paginated explorations strictly scoped to projectID after owner verification.
func (s *Service) List(ctx context.Context, actorID, rawProjectID string, filter ListFilter) (ListResult, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return ListResult{}, ErrValidation
	}
	projectID, ok := project.NormalizeUUID(rawProjectID)
	if !ok {
		return ListResult{}, ErrValidation
	}
	normFilter, err := NormalizeListFilter(filter)
	if err != nil {
		return ListResult{}, err
	}

	ownerID, err := s.repo.GetProjectOwnerID(ctx, projectID)
	if err != nil {
		return ListResult{}, err
	}
	if ownerID != normActor {
		return ListResult{}, ErrForbidden
	}

	return s.repo.ListByProject(ctx, projectID, normFilter)
}

// GetDetail returns Exploration detail and observation type summary after owner verification.
func (s *Service) GetDetail(ctx context.Context, actorID, rawExplorationID string) (Detail, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return Detail{}, ErrValidation
	}
	expID, ok := project.NormalizeUUID(rawExplorationID)
	if !ok {
		return Detail{}, ErrValidation
	}

	detail, ownerID, err := s.repo.GetDetailWithOwner(ctx, expID)
	if err != nil {
		return Detail{}, err
	}
	if ownerID != normActor {
		return Detail{}, ErrForbidden
	}
	return detail, nil
}

// ListObservations returns paginated exploration_observations after verifying exploration ownership.
func (s *Service) ListObservations(ctx context.Context, actorID, rawExplorationID string, filter ObservationFilter) (ObservationListResult, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return ObservationListResult{}, ErrValidation
	}
	expID, ok := project.NormalizeUUID(rawExplorationID)
	if !ok {
		return ObservationListResult{}, ErrValidation
	}
	normFilter, err := NormalizeObservationFilter(filter)
	if err != nil {
		return ObservationListResult{}, err
	}

	detail, ownerID, err := s.repo.GetDetailWithOwner(ctx, expID)
	if err != nil {
		return ObservationListResult{}, err
	}
	if ownerID != normActor {
		return ObservationListResult{}, ErrForbidden
	}

	return s.repo.ListObservationsByExploration(ctx, detail.ProjectID, detail.ID, normFilter)
}
