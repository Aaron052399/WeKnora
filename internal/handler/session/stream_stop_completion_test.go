package session

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tencent/WeKnora/internal/types"
	"github.com/Tencent/WeKnora/internal/types/interfaces"
)

// A user stop must not close the SSE response: the cancelled turn publishes its
// completion - the only event carrying the turn's token usage - only after the
// stop event has been read. These cases pin that window, and pin the fact that
// it is bounded.
func TestHandleAgentEventsForSSE_StopKeepsReadingForCompletion(t *testing.T) {
	usage := &types.TokenUsage{PromptTokens: 100, CompletionTokens: 20, TotalTokens: 120}
	stop := interfaces.StreamEvent{ID: "stop-1", Type: "stop", Done: true}
	// Content published after the stop must not reach the client: the user
	// already stopped that answer.
	lateAnswer := interfaces.StreamEvent{
		ID: "answer-1", Type: types.ResponseTypeAnswer, Content: "late answer text", Done: true,
	}
	complete := interfaces.StreamEvent{
		ID: "complete-1", Type: types.ResponseTypeComplete, Done: true,
		Usage: usage,
		Data:  map[string]interface{}{"usage": usage},
	}

	tests := []struct {
		name         string
		batches      [][]interfaces.StreamEvent
		wantComplete bool
		wantUsage    bool
	}{
		{
			"completion_after_stop_is_delivered",
			[][]interfaces.StreamEvent{{stop}, nil, {lateAnswer, complete}},
			true,
			true,
		},
		{
			"completion_in_the_same_batch_as_stop",
			[][]interfaces.StreamEvent{{stop, complete}},
			true,
			true,
		},
		{
			"no_completion_closes_after_the_grace_window",
			[][]interfaces.StreamEvent{{stop}},
			false,
			false,
		},
		{
			// A stop during the first LLM round leaves the turn without any
			// reported usage: the completion still closes the stream, and the
			// turn simply has nothing to bill. Must not hang for the window.
			"completion_without_usage_after_stop",
			[][]interfaces.StreamEvent{{stop}, {{
				ID: "complete-2", Type: types.ResponseTypeComplete, Done: true,
			}}},
			true,
			false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stream := &titleBatchStream{batches: tt.batches}
			h := &Handler{streamManager: stream, stopGrace: 500 * time.Millisecond}
			c, recorder := newTestGinContext(t, "")
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c.Request = c.Request.WithContext(ctx)

			start := time.Now()
			h.handleAgentEventsForSSE(ctx, c, "sess1", "msg1", "req-1", nil, true, publicStreamRewriter())
			elapsed := time.Since(start)

			require.NoError(t, ctx.Err(), "stream did not finish before the test deadline")
			assert.Less(t, elapsed, 2*time.Second, "the grace window must stay bounded")

			body := recorder.Body.String()
			assert.Contains(t, body, `"response_type":"stop"`)
			assert.NotContains(t, body, "late answer text",
				"content published after a stop must not be forwarded")

			if !tt.wantComplete {
				assert.NotContains(t, body, `"response_type":"complete"`)
				return
			}
			assert.Contains(t, body, `"response_type":"complete"`)
			assert.Equal(t, 1, strings.Count(body, `"response_type":"complete"`),
				"exactly one completion must be published")
			if !tt.wantUsage {
				assert.NotContains(t, body, `"usage"`,
					"a turn with no reported usage must not invent one")
				return
			}
			// The usage is what makes the interrupted turn billable; without
			// it on the wire the turn is charged nothing.
			assert.Contains(t, body, `"total_tokens":120`)
		})
	}
}

// The grace window must never delay a normal turn: a completion that arrives
// without a preceding stop keeps closing the stream immediately.
func TestHandleAgentEventsForSSE_NoStopKeepsClosingOnCompletion(t *testing.T) {
	stream := &titleBatchStream{batches: [][]interfaces.StreamEvent{{
		{ID: "complete-1", Type: types.ResponseTypeComplete, Done: true},
	}}}
	h := &Handler{streamManager: stream, stopGrace: time.Minute}
	c, recorder := newTestGinContext(t, "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c.Request = c.Request.WithContext(ctx)

	start := time.Now()
	h.handleAgentEventsForSSE(ctx, c, "sess1", "msg1", "req-1", nil, false, publicStreamRewriter())
	assert.Less(t, time.Since(start), 2*time.Second,
		"a turn that was never stopped must not wait for the stop grace window")
	assert.Contains(t, recorder.Body.String(), `"response_type":"complete"`)
}
