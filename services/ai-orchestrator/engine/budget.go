package engine

import "fmt"

// BudgetState tracks independent execution, replan, repeat-state, and token budgets.
// None of these counters ever mutate execution_jobs.attempt_number.
type BudgetState struct {
	CurrentPages     int
	ReasoningSteps   int
	ReplansUsed      int
	RepeatStateCount int
	LastStateHash    string
	TokensIn         int64
	TokensOut        int64
}

// CheckStep verifies reasoning step, page, replan, and repeat-state ceilings against env.
func (b *BudgetState) CheckStep(env EnvelopeSnapshot) error {
	if env.MaxPages > 0 && b.CurrentPages > env.MaxPages {
		return fmt.Errorf("%w: pages %d exceeds max_pages %d", ErrBudgetExhausted, b.CurrentPages, env.MaxPages)
	}
	if env.MaxReasoningSteps > 0 && b.ReasoningSteps >= env.MaxReasoningSteps {
		return fmt.Errorf("%w: reasoning_steps %d reached max_reasoning_steps %d", ErrBudgetExhausted, b.ReasoningSteps, env.MaxReasoningSteps)
	}
	if env.MaxReplans >= 0 && b.ReplansUsed > env.MaxReplans {
		return fmt.Errorf("%w: replans %d exceeds max_replans %d", ErrBudgetExhausted, b.ReplansUsed, env.MaxReplans)
	}
	if env.RepeatStateLimit > 0 && b.RepeatStateCount >= env.RepeatStateLimit {
		return fmt.Errorf("%w: repeat_state_count %d reached repeat_state_limit %d", ErrBudgetExhausted, b.RepeatStateCount, env.RepeatStateLimit)
	}
	return nil
}

// CheckTokenBudget verifies projected token consumption stays inside env.MaxTokensBudget.
func (b *BudgetState) CheckTokenBudget(env EnvelopeSnapshot, estimatedNext int) error {
	if env.MaxTokensBudget <= 0 {
		return nil
	}
	if b.TokensIn+b.TokensOut+int64(estimatedNext) > env.MaxTokensBudget {
		return fmt.Errorf("%w: projected tokens exceed max_tokens_budget %d", ErrBudgetExhausted, env.MaxTokensBudget)
	}
	return nil
}

// ObserveStateHash updates repeat-state tracking monotonically for stagnation detection.
func (b *BudgetState) ObserveStateHash(stateHash string) {
	if stateHash == "" {
		return
	}
	if stateHash == b.LastStateHash {
		b.RepeatStateCount++
	} else {
		b.LastStateHash = stateHash
		b.RepeatStateCount = 0
	}
}

// CanReplan reports whether one additional bounded replan fits within env.MaxReplans.
func (b *BudgetState) CanReplan(env EnvelopeSnapshot) bool {
	return b.ReplansUsed < env.MaxReplans
}
