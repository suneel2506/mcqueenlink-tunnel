package tests

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/models"
)

type registeredAccount struct {
	UserID       string
	Email        string
	AccessToken  string
	PersonalOrg  models.Organization
}

// registerVerifiedAccount creates, verifies, and logs in a real customer account via Phase 2 auth endpoints.
func registerVerifiedAccount(t *testing.T, baseURL, fullName, email, password string) registeredAccount {
	t.Helper()

	regResp, regEnv := doAuthRequest(t, http.MethodPost, baseURL+"/api/v1/auth/register", map[string]any{
		"fullName":        fullName,
		"email":           email,
		"password":        password,
		"confirmPassword": password,
		"acceptTerms":     true,
	}, nil, nil)
	if regResp.StatusCode != http.StatusCreated || !regEnv.OK {
		t.Fatalf("register %s failed: status=%d err=%+v", email, regResp.StatusCode, regEnv.Error)
	}

	var regData models.RegisterResponse
	if err := json.Unmarshal(regEnv.Data, &regData); err != nil {
		t.Fatalf("unmarshal register response: %v", err)
	}
	if regData.DevVerificationToken == "" {
		t.Fatalf("expected devVerificationToken in test mode for %s", email)
	}

	verResp, verEnv := doAuthRequest(t, http.MethodPost, baseURL+"/api/v1/auth/verify-email", map[string]any{
		"token": regData.DevVerificationToken,
	}, nil, nil)
	if verResp.StatusCode != http.StatusOK || !verEnv.OK {
		t.Fatalf("verify email %s failed: status=%d err=%+v", email, verResp.StatusCode, verEnv.Error)
	}

	loginResp, loginEnv := doAuthRequest(t, http.MethodPost, baseURL+"/api/v1/auth/login", map[string]any{
		"email":    email,
		"password": password,
	}, nil, nil)
	if loginResp.StatusCode != http.StatusOK || !loginEnv.OK {
		t.Fatalf("login %s failed: status=%d err=%+v", email, loginResp.StatusCode, loginEnv.Error)
	}

	var loginData models.LoginResponse
	if err := json.Unmarshal(loginEnv.Data, &loginData); err != nil {
		t.Fatalf("unmarshal login response: %v", err)
	}

	return registeredAccount{
		UserID:      loginData.User.ID,
		Email:       loginData.User.Email,
		AccessToken: loginData.AccessToken,
		PersonalOrg: regData.Organization,
	}
}

func authHeaders(token string) map[string]string {
	return map[string]string{
		"Authorization": "Bearer " + token,
	}
}

func TestPhase3OrganizationLifecycleAndPersonalWorkspaceProtection(t *testing.T) {
	ts, _, _ := newAuthTestServer(t, 200)
	alice := registerVerifiedAccount(t, ts.URL, "Alice Rivera", "alice.org@example.com", "StrongPass123!")
	bob := registerVerifiedAccount(t, ts.URL, "Bob Chen", "bob.org@example.com", "StrongPass123!")

	// 1. Newly registered user retains their personal workspace with isPersonal=true and ownerUserId=alice.UserID.
	if !alice.PersonalOrg.IsPersonal {
		t.Fatalf("expected personal workspace isPersonal=true on registration")
	}
	if alice.PersonalOrg.OwnerUserID != alice.UserID {
		t.Fatalf("expected personal workspace ownerUserId=%s, got %s", alice.UserID, alice.PersonalOrg.OwnerUserID)
	}

	// 2. Attempting to delete personal workspace must be rejected (400).
	delPersonalResp, delPersonalEnv := doAuthRequest(t, http.MethodDelete, ts.URL+"/api/v1/organizations/"+alice.PersonalOrg.ID, nil, authHeaders(alice.AccessToken), nil)
	if delPersonalResp.StatusCode != http.StatusBadRequest || delPersonalEnv.Error == nil || delPersonalEnv.Error.Code != "PERSONAL_WORKSPACE_PROTECTED" {
		t.Fatalf("expected 400 PERSONAL_WORKSPACE_PROTECTED for personal workspace delete, got %d (%+v)", delPersonalResp.StatusCode, delPersonalEnv.Error)
	}

	// 3. Reject unsafe javascript: avatar URL on org creation.
	badAvatarResp, _ := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/organizations", map[string]any{
		"name":      "Unsafe Avatar Team",
		"avatarUrl": "javascript:alert(1)",
	}, authHeaders(alice.AccessToken), nil)
	if badAvatarResp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for javascript: avatarUrl, got %d", badAvatarResp.StatusCode)
	}

	// 4. Create a new free team organization.
	createResp, createEnv := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/organizations", map[string]any{
		"name":        "Northstar Ops",
		"description": "Self-hosted Debian lab and edge connectors",
		"avatarUrl":   "https://assets.example.com/northstar.png",
		"region":      "Debian Home Server (EU)",
	}, authHeaders(alice.AccessToken), nil)
	if createResp.StatusCode != http.StatusCreated || !createEnv.OK {
		t.Fatalf("create org failed: status=%d err=%+v", createResp.StatusCode, createEnv.Error)
	}
	var teamOrg models.Organization
	if err := json.Unmarshal(createEnv.Data, &teamOrg); err != nil {
		t.Fatalf("unmarshal org: %v", err)
	}
	if teamOrg.IsPersonal || teamOrg.OwnerUserID != alice.UserID || teamOrg.Plan != "Free Public Platform" {
		t.Fatalf("unexpected team org attributes: %+v", teamOrg)
	}

	// 5. Cross-organization unauthorized access: Bob cannot view, update, list members, or delete Alice's org.
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/organizations/" + teamOrg.ID, nil},
		{http.MethodPatch, "/api/v1/organizations/" + teamOrg.ID, map[string]any{"name": "Hijacked"}},
		{http.MethodDelete, "/api/v1/organizations/" + teamOrg.ID, nil},
		{http.MethodGet, "/api/v1/organizations/" + teamOrg.ID + "/members", nil},
		{http.MethodGet, "/api/v1/organizations/" + teamOrg.ID + "/invitations", nil},
	} {
		resp, _ := doAuthRequest(t, tc.method, ts.URL+tc.path, tc.body, authHeaders(bob.AccessToken), nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("cross-org %s %s expected 403 Forbidden for non-member Bob, got %d", tc.method, tc.path, resp.StatusCode)
		}
	}

	// 6. Alice updates organization name and description.
	updResp, updEnv := doAuthRequest(t, http.MethodPatch, ts.URL+"/api/v1/organizations/"+teamOrg.ID, map[string]any{
		"name":        "Northstar Infrastructure",
		"description": "Updated team description",
	}, authHeaders(alice.AccessToken), nil)
	if updResp.StatusCode != http.StatusOK || !updEnv.OK {
		t.Fatalf("update org failed: %d %+v", updResp.StatusCode, updEnv.Error)
	}

	// 7. Confirm wrong confirmation name blocks deletion.
	wrongDelResp, _ := doAuthRequest(t, http.MethodDelete, ts.URL+"/api/v1/organizations/"+teamOrg.ID, map[string]any{
		"confirmName": "Wrong Name",
	}, authHeaders(alice.AccessToken), nil)
	if wrongDelResp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on mismatched confirmName, got %d", wrongDelResp.StatusCode)
	}

	// 8. Owner deletes organization with matching confirmation name.
	delResp, delEnv := doAuthRequest(t, http.MethodDelete, ts.URL+"/api/v1/organizations/"+teamOrg.ID, map[string]any{
		"confirmName": "Northstar Infrastructure",
	}, authHeaders(alice.AccessToken), nil)
	if delResp.StatusCode != http.StatusOK || !delEnv.OK {
		t.Fatalf("expected 200 on owner org delete, got %d (%+v)", delResp.StatusCode, delEnv.Error)
	}

	// 9. Deleted organization is no longer accessible.
	afterResp, _ := doAuthRequest(t, http.MethodGet, ts.URL+"/api/v1/organizations/"+teamOrg.ID, nil, authHeaders(alice.AccessToken), nil)
	if afterResp.StatusCode != http.StatusForbidden && afterResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 403/404 after org deletion, got %d", afterResp.StatusCode)
	}
}

func TestPhase3InvitationSecurityLifecycleAndTokenReplay(t *testing.T) {
	ts, srv, _ := newAuthTestServer(t, 200)
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	currentNow := baseNow
	srv.OrgService.SetClock(func() time.Time { return currentNow })

	alice := registerVerifiedAccount(t, ts.URL, "Alice Admin", "alice.inv@example.com", "StrongPass123!")
	bob := registerVerifiedAccount(t, ts.URL, "Bob Dev", "bob.inv@example.com", "StrongPass123!")
	carol := registerVerifiedAccount(t, ts.URL, "Carol Viewer", "carol.inv@example.com", "StrongPass123!")

	// Create team org.
	_, orgEnv := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/organizations", map[string]any{
		"name": "Secure Mesh Team",
	}, authHeaders(alice.AccessToken), nil)
	var org models.Organization
	_ = json.Unmarshal(orgEnv.Data, &org)

	// 1. Super Admin assignment via invitation must be rejected (422).
	superInvResp, _ := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/organizations/"+org.ID+"/invitations", map[string]any{
		"email": bob.Email,
		"role":  "Super Admin",
	}, authHeaders(alice.AccessToken), nil)
	if superInvResp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 when inviting as Super Admin, got %d", superInvResp.StatusCode)
	}

	// 2. Invite Bob as Developer.
	invResp, invEnv := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/organizations/"+org.ID+"/invitations", map[string]any{
		"email": bob.Email,
		"role":  "Developer",
	}, authHeaders(alice.AccessToken), nil)
	if invResp.StatusCode != http.StatusCreated || !invEnv.OK {
		t.Fatalf("create invite failed: %d %+v", invResp.StatusCode, invEnv.Error)
	}
	if !strings.Contains(invResp.Header.Get("Cache-Control"), "no-store") {
		t.Fatalf("expected Cache-Control: no-store on invitation creation")
	}
	var inv1 models.OrganizationInvitation
	_ = json.Unmarshal(invEnv.Data, &inv1)
	if inv1.DevInviteToken == "" {
		t.Fatalf("expected devInviteToken in test mode")
	}
	oldToken := inv1.DevInviteToken

	// 3. Resending invitation must rotate token hash, invalidating the old token.
	resendResp, resendEnv := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/organizations/"+org.ID+"/invitations/"+inv1.ID+"/resend", nil, authHeaders(alice.AccessToken), nil)
	if resendResp.StatusCode != http.StatusOK || !resendEnv.OK {
		t.Fatalf("resend invite failed: %d %+v", resendResp.StatusCode, resendEnv.Error)
	}
	var invResent models.OrganizationInvitation
	_ = json.Unmarshal(resendEnv.Data, &invResent)
	if invResent.DevInviteToken == "" || invResent.DevInviteToken == oldToken {
		t.Fatalf("expected rotated devInviteToken on resend")
	}

	oldAcceptResp, _ := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/invitations/"+oldToken+"/accept", nil, authHeaders(bob.AccessToken), nil)
	if oldAcceptResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when attempting to use pre-resend token, got %d", oldAcceptResp.StatusCode)
	}

	// 4. Unauthorized invitation acceptance: Carol cannot accept Bob's invitation token (403).
	carolAcceptResp, _ := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/invitations/"+invResent.DevInviteToken+"/accept", nil, authHeaders(carol.AccessToken), nil)
	if carolAcceptResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when Carol tries to accept Bob's invitation, got %d", carolAcceptResp.StatusCode)
	}

	// 5. Expired invitation cannot be accepted.
	currentNow = baseNow.Add(8 * 24 * time.Hour)
	expResp, expEnv := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/invitations/"+invResent.DevInviteToken+"/accept", nil, authHeaders(bob.AccessToken), nil)
	if expResp.StatusCode != http.StatusBadRequest || expEnv.Error == nil || expEnv.Error.Code != "INVITATION_EXPIRED" {
		t.Fatalf("expected 400 INVITATION_EXPIRED for expired token, got %d (%+v)", expResp.StatusCode, expEnv.Error)
	}

	// 6. Reset clock, resend again, Bob sees it in /invitations/mine and accepts it.
	currentNow = baseNow.Add(1 * time.Hour)
	_, resend2Env := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/organizations/"+org.ID+"/invitations/"+inv1.ID+"/resend", nil, authHeaders(alice.AccessToken), nil)
	var invValid models.OrganizationInvitation
	_ = json.Unmarshal(resend2Env.Data, &invValid)

	mineResp, mineEnv := doAuthRequest(t, http.MethodGet, ts.URL+"/api/v1/invitations/mine", nil, authHeaders(bob.AccessToken), nil)
	if mineResp.StatusCode != http.StatusOK || !mineEnv.OK {
		t.Fatalf("list my invitations failed: %d", mineResp.StatusCode)
	}
	var myInvites []models.OrganizationInvitation
	_ = json.Unmarshal(mineEnv.Data, &myInvites)
	if len(myInvites) != 1 || myInvites[0].OrganizationID != org.ID {
		t.Fatalf("expected 1 pending invitation for Bob, got %+v", myInvites)
	}

	acceptResp, acceptEnv := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/invitations/"+invValid.DevInviteToken+"/accept", nil, authHeaders(bob.AccessToken), nil)
	if acceptResp.StatusCode != http.StatusOK || !acceptEnv.OK {
		t.Fatalf("bob accept invitation failed: %d %+v", acceptResp.StatusCode, acceptEnv.Error)
	}

	// 7. Token replay attempt must be denied (409 Conflict).
	replayResp, _ := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/invitations/"+invValid.DevInviteToken+"/accept", nil, authHeaders(bob.AccessToken), nil)
	if replayResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on invitation token replay, got %d", replayResp.StatusCode)
	}

	// 8. Invite Carol, revoke it, and verify revoked token cannot be accepted.
	_, carolInvEnv := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/organizations/"+org.ID+"/invitations", map[string]any{
		"email": carol.Email,
		"role":  "Viewer",
	}, authHeaders(alice.AccessToken), nil)
	var carolInv models.OrganizationInvitation
	_ = json.Unmarshal(carolInvEnv.Data, &carolInv)

	revokeResp, _ := doAuthRequest(t, http.MethodDelete, ts.URL+"/api/v1/organizations/"+org.ID+"/invitations/"+carolInv.ID, nil, authHeaders(alice.AccessToken), nil)
	if revokeResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on revoke invitation, got %d", revokeResp.StatusCode)
	}
	revokedAcceptResp, _ := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/invitations/"+carolInv.DevInviteToken+"/accept", nil, authHeaders(carol.AccessToken), nil)
	if revokedAcceptResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 when accepting revoked invitation, got %d", revokedAcceptResp.StatusCode)
	}

	// 9. Re-invite Carol, Carol rejects it, and replay of rejected token fails (409).
	_, carolInv2Env := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/organizations/"+org.ID+"/invitations", map[string]any{
		"email": carol.Email,
		"role":  "Viewer",
	}, authHeaders(alice.AccessToken), nil)
	var carolInv2 models.OrganizationInvitation
	_ = json.Unmarshal(carolInv2Env.Data, &carolInv2)

	rejectResp, _ := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/invitations/"+carolInv2.DevInviteToken+"/reject", nil, authHeaders(carol.AccessToken), nil)
	if rejectResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on Carol rejecting invitation, got %d", rejectResp.StatusCode)
	}
	rejectReplayResp, _ := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/invitations/"+carolInv2.DevInviteToken+"/accept", nil, authHeaders(carol.AccessToken), nil)
	if rejectReplayResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 when accepting already-rejected invitation, got %d", rejectReplayResp.StatusCode)
	}
}

func TestPhase3RBACRoleEscalationOwnershipTransferAndLastAdminProtection(t *testing.T) {
	ts, _, _ := newAuthTestServer(t, 200)
	alice := registerVerifiedAccount(t, ts.URL, "Alice Owner", "alice.rbac@example.com", "StrongPass123!")
	bob := registerVerifiedAccount(t, ts.URL, "Bob Dev", "bob.rbac@example.com", "StrongPass123!")
	carol := registerVerifiedAccount(t, ts.URL, "Carol Viewer", "carol.rbac@example.com", "StrongPass123!")

	// Alice creates team organization.
	_, orgEnv := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/organizations", map[string]any{
		"name": "RBAC Guard Labs",
	}, authHeaders(alice.AccessToken), nil)
	var org models.Organization
	_ = json.Unmarshal(orgEnv.Data, &org)

	// Invite and add Bob as Developer, Carol as Viewer.
	for _, invite := range []struct {
		acct registeredAccount
		role string
	}{
		{bob, "Developer"},
		{carol, "Viewer"},
	} {
		_, invEnv := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/organizations/"+org.ID+"/invitations", map[string]any{
			"email": invite.acct.Email,
			"role":  invite.role,
		}, authHeaders(alice.AccessToken), nil)
		var inv models.OrganizationInvitation
		_ = json.Unmarshal(invEnv.Data, &inv)
		resp, _ := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/invitations/"+inv.DevInviteToken+"/accept", nil, authHeaders(invite.acct.AccessToken), nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("accept invite for %s failed: %d", invite.acct.Email, resp.StatusCode)
		}
	}

	// 1. Developer (Bob) & Viewer (Carol) cannot modify org settings, invite members, change roles, or remove others.
	for _, acct := range []registeredAccount{bob, carol} {
		if resp, _ := doAuthRequest(t, http.MethodPatch, ts.URL+"/api/v1/organizations/"+org.ID, map[string]any{"name": "Nope"}, authHeaders(acct.AccessToken), nil); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for %s PATCH org, got %d", acct.Email, resp.StatusCode)
		}
		if resp, _ := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/organizations/"+org.ID+"/invitations", map[string]any{"email": "x@example.com", "role": "Viewer"}, authHeaders(acct.AccessToken), nil); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for %s POST invite, got %d", acct.Email, resp.StatusCode)
		}
		if resp, _ := doAuthRequest(t, http.MethodPatch, ts.URL+"/api/v1/organizations/"+org.ID+"/members/"+alice.UserID, map[string]any{"role": "Viewer"}, authHeaders(acct.AccessToken), nil); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for %s PATCH member role, got %d", acct.Email, resp.StatusCode)
		}
		if resp, _ := doAuthRequest(t, http.MethodDelete, ts.URL+"/api/v1/organizations/"+org.ID+"/members/"+alice.UserID, nil, authHeaders(acct.AccessToken), nil); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for %s DELETE member, got %d", acct.Email, resp.StatusCode)
		}
		if resp, _ := doAuthRequest(t, http.MethodDelete, ts.URL+"/api/v1/organizations/"+org.ID, nil, authHeaders(acct.AccessToken), nil); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for %s DELETE org, got %d", acct.Email, resp.StatusCode)
		}
	}

	// 2. Self-role modification is blocked (403) even for Alice.
	if resp, _ := doAuthRequest(t, http.MethodPatch, ts.URL+"/api/v1/organizations/"+org.ID+"/members/"+alice.UserID, map[string]any{"role": "Viewer"}, authHeaders(alice.AccessToken), nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on self-role modification, got %d", resp.StatusCode)
	}

	// 3. Super Admin escalation via PATCH member role is blocked (422).
	if resp, _ := doAuthRequest(t, http.MethodPatch, ts.URL+"/api/v1/organizations/"+org.ID+"/members/"+bob.UserID, map[string]any{"role": "Super Admin"}, authHeaders(alice.AccessToken), nil); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on Super Admin escalation via PATCH member, got %d", resp.StatusCode)
	}

	// 4. Promote Bob to Organization Admin; verify non-owner Admin (Bob) still cannot delete the org (403) or demote owner Alice (409).
	promResp, _ := doAuthRequest(t, http.MethodPatch, ts.URL+"/api/v1/organizations/"+org.ID+"/members/"+bob.UserID, map[string]any{"role": "Organization Admin"}, authHeaders(alice.AccessToken), nil)
	if promResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 promoting Bob to Organization Admin, got %d", promResp.StatusCode)
	}
	if resp, _ := doAuthRequest(t, http.MethodDelete, ts.URL+"/api/v1/organizations/"+org.ID, nil, authHeaders(bob.AccessToken), nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when non-owner admin Bob attempts org deletion, got %d", resp.StatusCode)
	}
	if resp, _ := doAuthRequest(t, http.MethodPatch, ts.URL+"/api/v1/organizations/"+org.ID+"/members/"+alice.UserID, map[string]any{"role": "Developer"}, authHeaders(bob.AccessToken), nil); resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 when demoting current owner Alice before ownership transfer, got %d", resp.StatusCode)
	}
	if resp, _ := doAuthRequest(t, http.MethodDelete, ts.URL+"/api/v1/organizations/"+org.ID+"/members/"+alice.UserID, nil, authHeaders(bob.AccessToken), nil); resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 when removing current owner Alice before ownership transfer, got %d", resp.StatusCode)
	}

	// 5. Alice transfers ownership to Carol (currently Viewer) -> Carol becomes owner AND Organization Admin.
	txResp, txEnv := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/organizations/"+org.ID+"/transfer-ownership", map[string]any{
		"targetUserId": carol.UserID,
	}, authHeaders(alice.AccessToken), nil)
	if txResp.StatusCode != http.StatusOK || !txEnv.OK {
		t.Fatalf("ownership transfer to Carol failed: %d %+v", txResp.StatusCode, txEnv.Error)
	}
	var transferredOrg models.Organization
	_ = json.Unmarshal(txEnv.Data, &transferredOrg)
	if transferredOrg.OwnerUserID != carol.UserID {
		t.Fatalf("expected ownerUserId=%s after transfer, got %s", carol.UserID, transferredOrg.OwnerUserID)
	}

	// 6. Carol (now Owner + Org Admin) demotes Bob to Developer and removes Alice cleanly.
	if resp, _ := doAuthRequest(t, http.MethodPatch, ts.URL+"/api/v1/organizations/"+org.ID+"/members/"+bob.UserID, map[string]any{"role": "Developer"}, authHeaders(carol.AccessToken), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("expected Carol to demote Bob, got %d", resp.StatusCode)
	}
	if resp, _ := doAuthRequest(t, http.MethodDelete, ts.URL+"/api/v1/organizations/"+org.ID+"/members/"+alice.UserID, nil, authHeaders(carol.AccessToken), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("expected Carol to remove former owner Alice, got %d", resp.StatusCode)
	}

	// 7. Carol is now the last admin and owner — removing herself is blocked (409).
	if resp, _ := doAuthRequest(t, http.MethodDelete, ts.URL+"/api/v1/organizations/"+org.ID+"/members/"+carol.UserID, nil, authHeaders(carol.AccessToken), nil); resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 when last admin/owner Carol tries to remove herself, got %d", resp.StatusCode)
	}
}

func TestMigration003UpDownSQLStructure(t *testing.T) {
	upPath := filepath.Join("..", "migrations", "003_organizations_and_teams.up.sql")
	downPath := filepath.Join("..", "migrations", "003_organizations_and_teams.down.sql")

	upBytes, err := os.ReadFile(upPath)
	if err != nil {
		t.Fatalf("read migration 003 up: %v", err)
	}
	downBytes, err := os.ReadFile(downPath)
	if err != nil {
		t.Fatalf("read migration 003 down: %v", err)
	}

	upSQL := string(upBytes)
	downSQL := string(downBytes)

	for _, required := range []string{
		"ADD COLUMN IF NOT EXISTS description",
		"ADD COLUMN IF NOT EXISTS avatar_url",
		"ADD COLUMN IF NOT EXISTS is_personal",
		"ADD COLUMN IF NOT EXISTS owner_user_id",
		"CREATE TABLE IF NOT EXISTS organization_invitations",
		"token_hash",
		"uq_org_invitations_pending_email",
		"CHECK (role IN ('Organization Admin', 'Developer', 'Viewer'))",
	} {
		if !strings.Contains(upSQL, required) {
			t.Errorf("migration 003 up SQL missing expected clause: %s", required)
		}
	}

	for _, required := range []string{
		"DROP TABLE IF EXISTS organization_invitations",
		"DROP COLUMN IF EXISTS owner_user_id",
		"DROP COLUMN IF EXISTS is_personal",
	} {
		if !strings.Contains(downSQL, required) {
			t.Errorf("migration 003 down SQL missing expected rollback clause: %s", required)
		}
	}
}
