package runtime

import "errors"

// ErrNativeCollectionDisabled is returned by every native collection entry point.
// Helper-Pod collection creates a Node-pinned Pod (and possibly a namespace) and
// then deletes them; deleting temporary resources is still a write, so HelmTrace
// never performs it in any analysis or collection path. The flag remains only to
// reject native collection explicitly before any Kubernetes client call. Exported
// evidence files remain the supported runtime source.
var ErrNativeCollectionDisabled = errors.New("native runtime collection is disabled: it creates temporary helper Pods and may create a namespace, which violates HelmTrace's strict read-only guarantee (no create/update/patch/delete of Kubernetes resources); supply exported socket evidence with --runtime-evidence <file> instead")
