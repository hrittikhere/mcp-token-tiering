package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type OrderInput struct {
	OrderID string `json:"orderId" jsonschema:"order ID, for example ord_123"`
}

type ToolOutput struct {
	Status int            `json:"status"`
	Body   map[string]any `json:"body"`
}

func callJSON(ctx context.Context, method, url, bearer string) (ToolOutput, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader([]byte("{}")))
	if err != nil {
		return ToolOutput{}, err
	}

	req.Header.Set("Authorization", bearer)
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return ToolOutput{}, err
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(resp.Body)
	log.Printf("forward %s %s -> %d", method, url, resp.StatusCode)

	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		parsed = map[string]any{"raw": string(raw)}
	}

	out := ToolOutput{Status: resp.StatusCode, Body: parsed}

	if resp.StatusCode >= 400 {
		return out, fmt.Errorf("downstream API rejected call: %s", string(raw))
	}

	return out, nil
}

func newOrdersMCPServer(orderAPI string, bearer string) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{
		Name:    "orders-mcp",
		Version: "v0.1.0",
	}, nil)

	mcp.AddTool(
		server,
		&mcp.Tool{
			Name:        "get_order_status",
			Description: "Read order status. Low-risk read tool. Requires orders:read.",
		},
		func(ctx context.Context, req *mcp.CallToolRequest, input OrderInput) (*mcp.CallToolResult, ToolOutput, error) {
			out, err := callJSON(ctx, http.MethodGet, orderAPI+"/orders/"+input.OrderID, bearer)
			return nil, out, err
		},
	)

	mcp.AddTool(
		server,
		&mcp.Tool{
			Name:        "cancel_order",
			Description: "Cancel an order. Write tool. Requires an exchanged token with orders:cancel.",
		},
		func(ctx context.Context, req *mcp.CallToolRequest, input OrderInput) (*mcp.CallToolResult, ToolOutput, error) {
			out, err := callJSON(ctx, http.MethodPost, orderAPI+"/orders/"+input.OrderID+"/cancel", bearer)
			return nil, out, err
		},
	)

	return server
}

func main() {
	orderAPI := os.Getenv("ORDER_API")
	if orderAPI == "" {
		orderAPI = "http://localhost:9100"
	}

	handler := mcp.NewStreamableHTTPHandler(
		func(r *http.Request) *mcp.Server {
			return newOrdersMCPServer(orderAPI, r.Header.Get("Authorization"))
		},
		&mcp.StreamableHTTPOptions{
			JSONResponse: true,
			Stateless:    true,
		},
	)

	mux := http.NewServeMux()
	mux.Handle("/mcp", handler)

	log.Println("Orders MCP server listening on http://localhost:9000/mcp")
	log.Fatal(http.ListenAndServe("127.0.0.1:9000", mux))
}
