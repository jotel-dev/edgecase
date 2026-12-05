package config

import "testing"

var (
    alice = address("g1wymu47drhr0kuq2098m792lytgtj2nyx77yrsm")
    bob   = address("g1juz2yxmdsa6audkp6ep9vfv80c8p5u76e03vvh")
)

func TestOwnerCanUpdate(cur realm, t *testing.T) {
    owner = alice
    configValue = ""

    testing.SetRealm(testing.NewUserRealm(alice))

    func(cur realm) {
        UpdateConfig(cur, "secure-value")
    }(cross(cur))

    if Config() != "secure-value" {
        t.Fatalf("owner update failed: got %q", Config())
    }
}

func TestUnauthorizedUpdateRejected(cur realm, t *testing.T) {
    owner = alice
    configValue = ""

    testing.SetRealm(testing.NewUserRealm(alice))

    func(cur realm) {
        UpdateConfig(cur, "owner-value")
    }(cross(cur))

    testing.SetRealm(testing.NewUserRealm(bob))

    if rec := revive(func() {
        func(cur realm) {
            UpdateConfig(cur, "attacker-value")
        }(cross(cur))
    }); rec == nil {
        t.Fatalf("expected unauthorized update to panic")
    }

    if Config() != "owner-value" {
        t.Fatalf("unauthorized update changed configuration: got %q", Config())
    }
}
