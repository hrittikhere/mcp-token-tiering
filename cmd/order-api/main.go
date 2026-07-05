package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
)

type claims map[string]any

type order struct {
	ID     string `json:"id"`
	Owner  string `json:"owner"`
	Status string `json:"status"`
}

type orderStore struct {
	mu     sync.Mutex
	orders map[string]*order
}

func loadOrders(path string) (*orderStore, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var list []*order
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, err
	}

	store := &orderStore{orders: make(map[string]*order, len(list))}
	for _, o := range list {
		store.orders[o.ID] = o
	}
	return store, nil
}

func (s *orderStore) get(id string) (*order, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.orders[id]
	return o, ok
}

func (s *orderStore) cancel(id string) (*order, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.orders[id]
	if !ok {
		return nil, false
	}
	o.Status = "CANCELLED"
	return o, true
}

var (
	store  *orderStore
	jwks   keyfunc.Keyfunc
	issuer string
)

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func parseBearer(r *http.Request) (claims, error) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return nil, errors.New("missing bearer token")
	}

	raw := strings.TrimPrefix(auth, "Bearer ")

	token, err := jwt.Parse(raw, jwks.Keyfunc,
		jwt.WithIssuer(issuer),
		jwt.WithExpirationRequired(),
		jwt.WithValidMethods([]string{"RS256", "ES256"}),
	)
	if err != nil || !token.Valid {
		return nil, errors.New("invalid token")
	}

	mc, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("invalid claims")
	}

	out := claims{}
	for k, v := range mc {
		out[k] = v
	}
	return out, nil
}

func claimString(c claims, name string) string {
	v, _ := c[name].(string)
	return v
}

func hasScope(c claims, wanted string) bool {
	for _, scope := range strings.Fields(claimString(c, "scope")) {
		if scope == wanted {
			return true
		}
	}
	return false
}

func audienceOK(c claims, wanted string) bool {
	switch aud := c["aud"].(type) {
	case string:
		return aud == wanted
	case []any:
		for _, item := range aud {
			if s, ok := item.(string); ok && s == wanted {
				return true
			}
		}
	}
	return false
}

// actorIdentity returns the agent identity from the token.
// Preferred: the RFC 8693 act claim, from an STS that supports delegation.
// Fallback: the azp claim, which Keycloak V2 sets to the client that
// performed the exchange.
func actorIdentity(c claims) string {
	if act, ok := c["act"].(map[string]any); ok {
		if sub, _ := act["sub"].(string); sub != "" {
			return sub
		}
	}
	if azp := claimString(c, "azp"); azp == "orders-agent" {
		return "client:" + azp
	}
	return ""
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func getOrderStatus(w http.ResponseWriter, r *http.Request) {
	c, err := parseBearer(r)
	if err != nil {
		log.Printf("read  order=%s  rejected: %v", r.PathValue("id"), err)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": err.Error()})
		return
	}

	if !hasScope(c, "orders:read") && !hasScope(c, "orders:cancel") {
		log.Printf("read  order=%s  sub=%v  denied: missing read scope", r.PathValue("id"), c["sub"])
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "orders:read scope required"})
		return
	}

	o, ok := store.get(r.PathValue("id"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "order not found"})
		return
	}

	log.Printf("read  order=%s  sub=%v  scope=%q  allowed", o.ID, c["sub"], c["scope"])
	writeJSON(w, http.StatusOK, map[string]any{
		"orderId": o.ID,
		"status":  o.Status,
		"subject": c["sub"],
		"scope":   c["scope"],
	})
}

func cancelOrder(w http.ResponseWriter, r *http.Request) {
	c, err := parseBearer(r)
	if err != nil {
		log.Printf("cancel order=%s  rejected: %v", r.PathValue("id"), err)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": err.Error()})
		return
	}

	actor := actorIdentity(c)

	switch {
	case !hasScope(c, "orders:cancel"):
		log.Printf("cancel order=%s  sub=%v  denied: missing cancel scope", r.PathValue("id"), c["sub"])
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "orders:cancel scope required"})
	case !audienceOK(c, "orders-api"):
		log.Printf("cancel order=%s  sub=%v  denied: wrong audience", r.PathValue("id"), c["sub"])
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "orders-api audience required"})
	case actor == "":
		log.Printf("cancel order=%s  sub=%v  denied: no actor identity", r.PathValue("id"), c["sub"])
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "actor identity required"})
	default:
		o, ok := store.get(r.PathValue("id"))
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "order not found"})
			return
		}
		if o.Status == "CANCELLED" {
			log.Printf("cancel order=%s  sub=%v  actor=%s  conflict: already cancelled", o.ID, c["sub"], actor)
			writeJSON(w, http.StatusConflict, map[string]any{"error": "order already cancelled"})
			return
		}

		updated, _ := store.cancel(r.PathValue("id"))
		log.Printf("cancel order=%s  sub=%v  actor=%s  allowed", updated.ID, c["sub"], actor)
		writeJSON(w, http.StatusOK, map[string]any{
			"orderId": updated.ID,
			"status":  updated.Status,
			"subject": c["sub"],
			"actor":   actor,
		})
	}
}

func main() {
	issuer = envOr("OIDC_ISSUER", "http://localhost:8080/realms/mcp-demo")
	jwksURL := envOr("JWKS_URL", issuer+"/protocol/openid-connect/certs")
	ordersPath := envOr("ORDERS_FILE", "orders.json")

	var err error
	store, err = loadOrders(ordersPath)
	if err != nil {
		log.Fatalf("failed to load orders from %s: %v", ordersPath, err)
	}

	jwks, err = keyfunc.NewDefaultCtx(context.Background(), []string{jwksURL})
	if err != nil {
		log.Fatalf("failed to load JWKS from %s: %v", jwksURL, err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /orders/{id}", getOrderStatus)
	mux.HandleFunc("POST /orders/{id}/cancel", cancelOrder)

	log.Println("Order API listening on http://localhost:9100")
	log.Fatal(http.ListenAndServe("127.0.0.1:9100", mux))
}
