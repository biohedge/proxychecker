package ui

import (
	"strings"
	"testing"

	"github.com/KOBRIjK/proxychecker/internal/node"
	"github.com/KOBRIjK/proxychecker/internal/runner"
	"github.com/stretchr/testify/require"
)

func TestCSVNoCredentialsOrFormulas(t *testing.T) {
	var b strings.Builder
	r := runner.Result{Node: node.Node{Name: "=1+1", Params: map[string]string{"uuid": "private-token"}}, Telegram: runner.ServiceResult{Mbps: 10, Status: "OK"}}
	require.NoError(t, RenderCSV(&b, []runner.Result{r}))
	require.Contains(t, b.String(), "'=1+1")
	require.Contains(t, b.String(), "telegram_web_mbps")
	require.NotContains(t, b.String(), "private-token")
}
