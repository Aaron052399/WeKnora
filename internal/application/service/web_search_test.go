package service

import (
	"context"
	"strings"
	"testing"

	"github.com/Tencent/WeKnora/internal/types"
)

// ---- mocks ----

// mockWSProviderRepo serves GetByID from a callback and records which tenants
// were looked up, so the fallback path can be asserted. The CRUD methods are
// inert.
type mockWSProviderRepo struct {
	byID  func(ctx context.Context, tenantID uint64, id string) (*types.WebSearchProviderEntity, error)
	calls []uint64 // tenant IDs GetByID was asked for, in order
}

func (m *mockWSProviderRepo) Create(context.Context, *types.WebSearchProviderEntity) error {
	return nil
}
func (m *mockWSProviderRepo) GetByID(
	ctx context.Context, tenantID uint64, id string,
) (*types.WebSearchProviderEntity, error) {
	m.calls = append(m.calls, tenantID)
	if m.byID == nil {
		return nil, nil
	}
	return m.byID(ctx, tenantID, id)
}
func (m *mockWSProviderRepo) GetDefault(
	context.Context, uint64,
) (*types.WebSearchProviderEntity, error) {
	return nil, nil
}
func (m *mockWSProviderRepo) GetDefaultWithPlatform(
	context.Context, uint64, uint64,
) (*types.WebSearchProviderEntity, error) {
	return nil, nil
}
func (m *mockWSProviderRepo) List(
	context.Context, uint64,
) ([]*types.WebSearchProviderEntity, error) {
	return nil, nil
}
func (m *mockWSProviderRepo) Update(context.Context, *types.WebSearchProviderEntity) error {
	return nil
}
func (m *mockWSProviderRepo) PatchSettings(
	context.Context, *types.WebSearchProviderEntity, []string,
) error {
	return nil
}
func (m *mockWSProviderRepo) Delete(context.Context, uint64, string) error { return nil }

func wsCtxWithTenant(tenantID uint64) context.Context {
	return context.WithValue(context.Background(), types.TenantIDContextKey, tenantID)
}

func wsProvider(id string, tenantID uint64) *types.WebSearchProviderEntity {
	return &types.WebSearchProviderEntity{
		ID: id, TenantID: tenantID, Name: "Tavily", Provider: "tavily",
	}
}

// ---- tests ----

// 执行阶段本租户查不到 provider 时，应回退平台租户（agent 解析阶段可能拿到平台 default 的 ID）
func TestResolveProviderCallFallsBackToPlatformTenant(t *testing.T) {
	repo := &mockWSProviderRepo{byID: func(
		_ context.Context, tenantID uint64, id string,
	) (*types.WebSearchProviderEntity, error) {
		if tenantID == 10000 && id == "platform-provider" {
			return wsProvider("platform-provider", 10000), nil
		}
		return nil, nil
	}}

	providerType, _, err := resolveProviderCall(wsCtxWithTenant(10012), repo, "platform-provider", nil, 10000)
	if err != nil {
		t.Fatalf("expected platform fallback to succeed, got error: %v", err)
	}
	if providerType != "tavily" {
		t.Fatalf("expected provider type tavily, got %q", providerType)
	}
	if len(repo.calls) != 2 || repo.calls[1] != 10000 {
		t.Fatalf("expected a second lookup in the platform tenant, got lookups %v", repo.calls)
	}
}

// 本租户有 provider 时优先用本租户，不回退平台
func TestResolveProviderCallPrefersTenantProvider(t *testing.T) {
	repo := &mockWSProviderRepo{byID: func(
		_ context.Context, tenantID uint64, id string,
	) (*types.WebSearchProviderEntity, error) {
		if tenantID == 10012 && id == "tenant-provider" {
			return wsProvider("tenant-provider", 10012), nil
		}
		return nil, nil
	}}

	providerType, _, err := resolveProviderCall(wsCtxWithTenant(10012), repo, "tenant-provider", nil, 10000)
	if err != nil {
		t.Fatalf("expected tenant provider to succeed, got error: %v", err)
	}
	if providerType != "tavily" {
		t.Fatalf("expected provider type tavily, got %q", providerType)
	}
	if len(repo.calls) != 1 {
		t.Fatalf("a tenant-owned provider must not trigger a platform lookup, got lookups %v", repo.calls)
	}
}

// 本租户和平台租户都没有 → provider not found
func TestResolveProviderCallNotFound(t *testing.T) {
	repo := &mockWSProviderRepo{}
	_, _, err := resolveProviderCall(wsCtxWithTenant(10012), repo, "missing", nil, 10000)
	if err == nil || !strings.Contains(err.Error(), "web search provider not found") {
		t.Fatalf("expected provider not found error, got: %v", err)
	}
}

// platformTenantID=0（未配置）时不查平台租户
func TestResolveProviderCallNoPlatformFallbackWhenZero(t *testing.T) {
	repo := &mockWSProviderRepo{byID: func(
		_ context.Context, tenantID uint64, id string,
	) (*types.WebSearchProviderEntity, error) {
		if tenantID == 10000 && id == "platform-provider" {
			return wsProvider("platform-provider", 10000), nil
		}
		return nil, nil
	}}

	_, _, err := resolveProviderCall(wsCtxWithTenant(10012), repo, "platform-provider", nil, 0)
	if err == nil || !strings.Contains(err.Error(), "web search provider not found") {
		t.Fatalf("expected provider not found error when platform fallback disabled, got: %v", err)
	}
	if len(repo.calls) != 1 {
		t.Fatalf("platform fallback disabled must mean one lookup, got %v", repo.calls)
	}
}

// 调用方本身就在平台租户里时，回退查询无意义，只查一次
func TestResolveProviderCallSkipsFallbackInsidePlatformTenant(t *testing.T) {
	repo := &mockWSProviderRepo{}

	_, _, err := resolveProviderCall(wsCtxWithTenant(10000), repo, "missing", nil, 10000)
	if err == nil {
		t.Fatal("expected an error for a missing provider")
	}
	if len(repo.calls) != 1 {
		t.Fatalf("a platform-tenant caller must not trigger a second lookup, got %v", repo.calls)
	}
}
