package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/kubev2v/migration-planner/internal/model"
	"github.com/kubev2v/migration-planner/internal/service/mappers"
	"github.com/kubev2v/migration-planner/internal/store"
	"github.com/kubev2v/migration-planner/pkg/log"
)

type AssessmentTransactionServicer interface {
	Create(ctx context.Context, form mappers.TransactionCreateForm) (model.AssessmentTransaction, error)
	Get(ctx context.Context, transactionID uuid.UUID) (*model.AssessmentTransaction, error)
	Insert(ctx context.Context, id uuid.UUID, inventory model.AssessmentInventory) (model.AssessmentTransaction, error)
	Rollback(ctx context.Context, id uuid.UUID) error
	Commit(ctx context.Context, id uuid.UUID) error
}

type AssessmentTransactionService struct {
	store  store.Store
	logger *log.StructuredLogger
}

func NewAssessmentTransactionService(store store.Store) *AssessmentTransactionService {
	return &AssessmentTransactionService{
		store:  store,
		logger: log.NewDebugLogger("assessment_transaction_service"),
	}
}

func (a *AssessmentTransactionService) Create(ctx context.Context, form mappers.TransactionCreateForm) (model.AssessmentTransaction, error) {
	transactions, err := a.store.Transaction().List(ctx, store.NewAssessmentTransactionQueryFilter().WithAssessmentIDs(form.AssessmentID))
	if err != nil {
		return model.AssessmentTransaction{}, fmt.Errorf("error listing transactions: %w", err)
	}

	if len(transactions) > 0 {
		// Only one open transaction allowed per assessment, enforced by DB constraints
		return transactions[0], nil
	}

	transaction, err := a.store.Transaction().Create(ctx, form.ToModel())
	if err != nil {
		return model.AssessmentTransaction{}, fmt.Errorf("error creating transaction: %w", err)
	}

	return *transaction, nil
}

func (a *AssessmentTransactionService) Get(ctx context.Context, id uuid.UUID) (model.AssessmentTransaction, error) {
	transaction, err := a.store.Transaction().Get(ctx, id)
	if err != nil {
		return model.AssessmentTransaction{}, fmt.Errorf("error getting transaction: %w", err)
	}

	return *transaction, nil
}

func (a *AssessmentTransactionService) Insert(ctx context.Context, id uuid.UUID, inventory model.AssessmentInventory) (model.AssessmentTransaction, error) {
	_, err := a.store.Transaction().Get(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrRecordNotFound) {
			return model.AssessmentTransaction{}, NewErrTransactionNotFound(id)
		}
		return model.AssessmentTransaction{}, fmt.Errorf("failed to get transaction: %w", err)
	}

	if err := a.store.Transaction().UpsertInventories(ctx, id, inventory); err != nil {
		return model.AssessmentTransaction{}, fmt.Errorf("failed to upsert inventories: %w", err)
	}

	return a.Get(ctx, id)
}

func (a *AssessmentTransactionService) Rollback(ctx context.Context, id uuid.UUID) error {
	_, err := a.store.Transaction().Get(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrRecordNotFound) {
			return NewErrTransactionNotFound(id)
		}
		return fmt.Errorf("failed to get transaction: %w", err)
	}

	if err := a.store.Transaction().Delete(ctx, id); err != nil {
		return fmt.Errorf("failed to delete transaction: %w", err)
	}

	return nil

}

func (a *AssessmentTransactionService) Commit(ctx context.Context, id uuid.UUID) error {
	_, err := a.store.Transaction().Get(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrRecordNotFound) {
			return NewErrTransactionNotFound(id)
		}
		return fmt.Errorf("failed to get transaction: %w", err)
	}

	//TODO implement me

	return nil
}
