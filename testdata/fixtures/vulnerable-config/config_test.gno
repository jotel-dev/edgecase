package vulnerableconfig

import "testing"

var (
    alice = address("g1wymu47drhr0kuq2098m792lytgtj2nyx77yrsm")
    bob   = address("g1juz2yxmdsa6audkp6ep9vfv80c8p5u76e03vvh")
)

func TestUnauthorizedUpdateSucceeds(cur realm, t *testing.T) {
    owner = alice
    configValue = ""

    testing.SetRealm(testing.NewUserRealm(alice))

    func(cur realm) {
        UpdateConfig(cur, "owner-value")
    }(cross(cur))

    testing.SetRealm(testing.NewUserRealm(bob))

    func(cur realm) {
        UpdateConfig(cur, "attacker-value")
    }(cross(cur))

    if Config() != "attacker-value" {
        t.Fatalf("expected vulnerable update to succeed, got %q", Config())
    }
}
