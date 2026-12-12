package msaspike

import (
	"context"
	"io"
	"os"
	"testing"
	"time"
)

func TestRealHPEMSAIntegration(t *testing.T) {
	python := os.Getenv("MCP_GATEWAY_MSA_PYTHON")
	if python == "" {
		t.Skip("real Python integration requires MCP_GATEWAY_MSA_PYTHON; run scripts/check-msa.ps1")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := Run(ctx, python, io.Discard); err != nil {
		t.Fatal(err)
	}
}
