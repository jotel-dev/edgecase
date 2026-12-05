package vulnerableconfig

var (
    owner address
    configValue string
)

func init(cur realm) {
    owner = cur.Previous().Address()
}

func UpdateConfig(cur realm, newValue string) {
    if !cur.IsCurrent() {
        panic("invalid realm context")
    }

    // VULNERABILITY: no owner authorization check.
    configValue = newValue
}

func Owner() address {
    return owner
}

func Config() string {
    return configValue
}