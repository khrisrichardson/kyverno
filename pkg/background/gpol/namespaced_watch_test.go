package gpol

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/kyverno/kyverno/api/kyverno"
	"github.com/kyverno/kyverno/pkg/background/common"
	"github.com/kyverno/kyverno/pkg/clients/dclient"
	"github.com/kyverno/kyverno/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
)

var (
	secretsGVR      = schema.GroupVersionResource{Version: "v1", Resource: "secrets"}
	clusterRolesGVR = schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterroles"}
	namespacesGVR   = schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}
)

// newSecretWatchManager returns a WatchManager on a fake dynamic client holding objects. Its
// watches never deliver events, so a test calls the handlers itself and nothing runs them
// concurrently. A list returns no objects at resourceVersion 100, which is where a scoped watch
// starts.
func newSecretWatchManager(t *testing.T, namespaced bool, objects ...runtime.Object) (*WatchManager, *dynamicfake.FakeDynamicClient) {
	t.Helper()
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		secretsGVR:      "SecretList",
		clusterRolesGVR: "ClusterRoleList",
		namespacesGVR:   "NamespaceList",
	}, objects...)
	dyn.PrependWatchReactor("*", func(clienttesting.Action) (bool, watch.Interface, error) {
		return true, watch.NewRaceFreeFake(), nil
	})
	dyn.PrependReactor("list", "*", func(clienttesting.Action) (bool, runtime.Object, error) {
		list := &unstructured.UnstructuredList{}
		list.SetResourceVersion("100")
		return true, list, nil
	})
	disco := dclient.NewFakeDiscoveryClient([]schema.GroupVersionResource{clusterRolesGVR})
	disco.AddGVRToGVKMapping(clusterRolesGVR, schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "ClusterRole"})
	wm := &WatchManager{
		log:    logging.WithName("test"),
		client: dclient.NewFakeClientWithDisco(dyn, kubefake.NewSimpleClientset(), disco),
		restMapper: &mockRESTMapper{fn: func(gk schema.GroupKind, _ string) (*meta.RESTMapping, error) {
			if gk.Kind == "ClusterRole" {
				return &meta.RESTMapping{Resource: clusterRolesGVR, Scope: meta.RESTScopeRoot}, nil
			}
			return &meta.RESTMapping{Resource: secretsGVR, Scope: meta.RESTScopeNamespace}, nil
		}},
		dynamicWatchers:   map[schema.GroupVersionResource]*watcher{},
		policyRefs:        map[string][]schema.GroupVersionResource{},
		refCount:          map[schema.GroupVersionResource]int{},
		namespacedWatches: namespaced,
	}
	t.Cleanup(wm.StopWatchers)
	return wm, dyn
}

// clonedSecret is a downstream cloned from the Secret src-uid. An empty sourceNamespace leaves the
// source namespace unrecorded, as on downstreams generated before it was recorded.
func clonedSecret(uid types.UID, namespace, sourceNamespace string) *unstructured.Unstructured {
	labels := map[string]string{
		kyverno.LabelAppManagedBy:     kyverno.ValueKyvernoApp,
		common.GenerateSourceUIDLabel: "src-uid",
	}
	if sourceNamespace != "" {
		labels[common.GenerateSourceNSLabel] = sourceNamespace
	}
	return makeUnstructured("10", "", "v1", "Secret", "copy", namespace, uid, labels)
}

func cloneSource() *unstructured.Unstructured {
	source := makeUnstructured("20", "", "v1", "Secret", "source", "src", "src-uid", nil)
	source.Object["data"] = map[string]any{"tls.crt": "cm90YXRlZA=="}
	return source
}

// requests returns the namespaces the client sent verb on gvr to, without duplicates. The empty
// namespace is a request across all namespaces.
func requests(dyn *dynamicfake.FakeDynamicClient, verb string, gvr schema.GroupVersionResource) []string {
	namespaces := map[string]bool{}
	for _, action := range dyn.Actions() {
		if action.GetVerb() == verb && action.GetResource() == gvr {
			namespaces[action.GetNamespace()] = true
		}
	}
	return slices.Sorted(maps.Keys(namespaces))
}

// watchResourceVersions returns the resourceVersion each namespace's watch started from.
func watchResourceVersions(dyn *dynamicfake.FakeDynamicClient) map[string]string {
	versions := map[string]string{}
	for _, action := range dyn.Actions() {
		if watchAction, ok := action.(clienttesting.WatchAction); ok && action.GetResource() == secretsGVR {
			versions[action.GetNamespace()] = watchAction.GetWatchRestrictions().ResourceVersion
		}
	}
	return versions
}

func scopedNamespaces(wm *WatchManager, gvr schema.GroupVersionResource) []string {
	wm.lock.Lock()
	defer wm.lock.Unlock()
	w := wm.dynamicWatchers[gvr]
	if w == nil || w.scoped == nil {
		return nil
	}
	return slices.Sorted(maps.Keys(w.scoped.watches))
}

// The flag is off by default. Then nothing changes: one watch across all namespaces, from the
// registered object's resourceVersion, and a source change lists its downstreams across all
// namespaces, even when the source namespace is recorded.
func TestNamespacedWatchesOff_WatchesAndListsAcrossAllNamespaces(t *testing.T) {
	t.Parallel()
	downstream := clonedSecret("ds-uid", "dst", "src")
	wm, dyn := newSecretWatchManager(t, false, downstream.DeepCopy())
	require.NoError(t, wm.SyncWatchers("clone-secret", nil, []*unstructured.Unstructured{downstream}, false))
	require.Eventually(t, func() bool { return len(requests(dyn, "watch", secretsGVR)) > 0 }, 2*time.Second, 10*time.Millisecond)
	assert.Equal(t, []string{""}, requests(dyn, "watch", secretsGVR))
	assert.Equal(t, map[string]string{"": "10"}, watchResourceVersions(dyn))
	assert.Empty(t, requests(dyn, "list", secretsGVR), "no list before the watch")
	wm.lock.Lock()
	assert.Nil(t, wm.dynamicWatchers[secretsGVR].scoped)
	wm.lock.Unlock()

	dyn.ClearActions()
	wm.handleUpdate(cloneSource(), secretsGVR)
	assert.Equal(t, []string{""}, requests(dyn, "list", secretsGVR), "downstreams are listed across all namespaces")
	assert.Empty(t, requests(dyn, "get", secretsGVR))
	var selectors []string
	for _, action := range dyn.Actions() {
		if list, ok := action.(clienttesting.ListAction); ok {
			selectors = append(selectors, list.GetListRestrictions().Labels.String())
		}
	}
	assert.Equal(t, []string{common.GenerateSourceUIDLabel + "=src-uid"}, selectors)
}

func TestNamespacedWatches_WatchesTheNamespacesOfClonedSecrets(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		downstreams []*unstructured.Unstructured
		want        []string
	}{
		{
			name:        "the downstream and source namespaces are watched",
			downstreams: []*unstructured.Unstructured{clonedSecret("ds-uid", "dst", "src")},
			want:        []string{"dst", "src"},
		},
		{
			// a downstream generated before the source namespace was recorded is watched in its
			// own namespace: it never turns the kind's watch into one across all namespaces
			name:        "a downstream without a recorded source namespace beside one with it",
			downstreams: []*unstructured.Unstructured{clonedSecret("ds-a", "dst-a", "src"), clonedSecret("ds-b", "dst-b", "")},
			want:        []string{"dst-a", "dst-b", "src"},
		},
		{
			name:        "only downstreams without a recorded source namespace",
			downstreams: []*unstructured.Unstructured{clonedSecret("ds-b", "dst-b", "")},
			want:        []string{"dst-b"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			wm, dyn := newSecretWatchManager(t, true)
			require.NoError(t, wm.SyncWatchers("clone-secret", nil, tt.downstreams, false))
			require.Eventually(t, func() bool {
				return len(requests(dyn, "watch", secretsGVR)) >= len(tt.want)
			}, 2*time.Second, 10*time.Millisecond)
			assert.Equal(t, tt.want, requests(dyn, "watch", secretsGVR))
			assert.Equal(t, tt.want, scopedNamespaces(wm, secretsGVR))
			for namespace, version := range watchResourceVersions(dyn) {
				assert.Equal(t, "100", version, "the watch in %q starts from a fresh resourceVersion, not the object's", namespace)
			}
			wm.lock.Lock()
			assert.Nil(t, wm.dynamicWatchers[secretsGVR].watcher, "no watch across all namespaces")
			wm.lock.Unlock()
		})
	}
}

// A cluster-scoped kind is still watched across all namespaces, and its source is still listed
// across all namespaces, as it is when the flag is off.
func TestNamespacedWatches_ClusterScopedCloneIsWatchedAcrossAllNamespaces(t *testing.T) {
	t.Parallel()
	downstream := makeUnstructured("10", "rbac.authorization.k8s.io", "v1", "ClusterRole", "copy", "", "ds-uid",
		map[string]string{kyverno.LabelAppManagedBy: kyverno.ValueKyvernoApp, common.GenerateSourceUIDLabel: "src-uid"})
	wm, dyn := newSecretWatchManager(t, true)
	require.NoError(t, wm.SyncWatchers("clone-clusterrole", nil, []*unstructured.Unstructured{downstream}, false))
	require.Eventually(t, func() bool { return len(requests(dyn, "watch", clusterRolesGVR)) > 0 }, 2*time.Second, 10*time.Millisecond)
	assert.Equal(t, []string{""}, requests(dyn, "watch", clusterRolesGVR))
	wm.lock.Lock()
	assert.Nil(t, wm.dynamicWatchers[clusterRolesGVR].scoped)
	assert.NotNil(t, wm.dynamicWatchers[clusterRolesGVR].watcher)
	wm.lock.Unlock()

	dyn.ClearActions()
	source := makeUnstructured("20", "rbac.authorization.k8s.io", "v1", "ClusterRole", "source", "", "src-uid", nil)
	wm.handleUpdate(source, clusterRolesGVR)
	assert.Equal(t, []string{""}, requests(dyn, "list", clusterRolesGVR))
}

func TestNamespacedWatches_SourceUpdateGetsEachDownstreamByName(t *testing.T) {
	t.Parallel()
	first := clonedSecret("ds-a", "dst-a", "src")
	second := clonedSecret("ds-b", "dst-b", "src")
	wm, dyn := newSecretWatchManager(t, true, first.DeepCopy(), second.DeepCopy())
	require.NoError(t, wm.SyncWatchers("clone-secret", nil, []*unstructured.Unstructured{first, second}, false))

	dyn.ClearActions()
	wm.handleUpdate(cloneSource(), secretsGVR)
	assert.Empty(t, requests(dyn, "list", secretsGVR), "no list to find the downstreams")
	assert.Equal(t, []string{"dst-a", "dst-b"}, requests(dyn, "get", secretsGVR))
	assert.Equal(t, []string{"dst-a", "dst-b"}, requests(dyn, "update", secretsGVR), "both downstreams follow the source")

	dyn.ClearActions()
	unrelated := makeUnstructured("21", "", "v1", "Secret", "other", "src", "other-uid", nil)
	wm.handleUpdate(unrelated, secretsGVR)
	assert.Empty(t, requests(dyn, "get", secretsGVR), "an object no downstream is cloned from needs no request")
	assert.Empty(t, requests(dyn, "list", secretsGVR))
}

// A copy with the same name that is not the cached downstream is left alone, as the list by
// label leaves it alone when the flag is off.
func TestNamespacedWatches_SourceUpdateSkipsAReplacement(t *testing.T) {
	t.Parallel()
	cached := clonedSecret("ds-a", "dst-a", "src")
	replacement := clonedSecret("replacement-uid", "dst-a", "src")
	wm, dyn := newSecretWatchManager(t, true, replacement)
	require.NoError(t, wm.SyncWatchers("clone-secret", nil, []*unstructured.Unstructured{cached}, false))

	dyn.ClearActions()
	wm.handleUpdate(cloneSource(), secretsGVR)
	assert.Equal(t, []string{"dst-a"}, requests(dyn, "get", secretsGVR))
	assert.Empty(t, requests(dyn, "update", secretsGVR))
}

func TestNamespacedWatches_SourceDeleteDeletesTheDownstreamsAndTheirWatches(t *testing.T) {
	t.Parallel()
	first := clonedSecret("ds-a", "dst-a", "src")
	second := clonedSecret("ds-b", "dst-b", "src")
	wm, dyn := newSecretWatchManager(t, true, first.DeepCopy(), second.DeepCopy())
	require.NoError(t, wm.SyncWatchers("clone-secret", nil, []*unstructured.Unstructured{first, second}, false))
	require.Equal(t, []string{"dst-a", "dst-b", "src"}, scopedNamespaces(wm, secretsGVR))

	dyn.ClearActions()
	wm.handleDelete(cloneSource(), secretsGVR)
	assert.Empty(t, requests(dyn, "list", secretsGVR))
	assert.Equal(t, []string{"dst-a", "dst-b"}, requests(dyn, "delete", secretsGVR))
	assert.Empty(t, scopedNamespaces(wm, secretsGVR), "no cached object needs a watch any more")
}

// A downstream deleted with its namespace cannot be recreated. Its cache entry is dropped, and the
// watches only it needed stop, whether the namespace is gone or still terminating.
func TestNamespacedWatches_DeletedNamespaceStopsItsWatch(t *testing.T) {
	t.Parallel()
	terminating := &unstructured.Unstructured{}
	terminating.SetAPIVersion("v1")
	terminating.SetKind("Namespace")
	terminating.SetName("dst-b")
	terminating.SetDeletionTimestamp(&metav1.Time{Time: time.Now()})
	for name, objects := range map[string][]runtime.Object{
		"namespace gone":        nil,
		"namespace terminating": {terminating},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			first := clonedSecret("ds-a", "dst-a", "src")
			second := clonedSecret("ds-b", "dst-b", "src")
			wm, dyn := newSecretWatchManager(t, true, objects...)
			dyn.PrependReactor("create", "secrets", func(clienttesting.Action) (bool, runtime.Object, error) {
				return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "copy", errors.New("namespace dst-b is being terminated"))
			})
			require.NoError(t, wm.SyncWatchers("clone-secret", nil, []*unstructured.Unstructured{first, second}, false))
			require.Equal(t, []string{"dst-a", "dst-b", "src"}, scopedNamespaces(wm, secretsGVR))

			wm.handleDelete(second, secretsGVR)
			assert.Equal(t, []string{"dst-a", "src"}, scopedNamespaces(wm, secretsGVR))
			wm.lock.Lock()
			defer wm.lock.Unlock()
			assert.NotContains(t, wm.dynamicWatchers[secretsGVR].metadataCache, types.UID("ds-b"))
		})
	}
}

func TestNamespacedWatches_StopsTheWatchOfANamespaceNoCachedObjectNeeds(t *testing.T) {
	t.Parallel()
	first := clonedSecret("ds-a", "dst-a", "src")
	second := clonedSecret("ds-b", "dst-b", "src")
	wm, _ := newSecretWatchManager(t, true, first.DeepCopy(), second.DeepCopy())
	require.NoError(t, wm.SyncWatchers("clone-secret", nil, []*unstructured.Unstructured{first, second}, false))
	require.Equal(t, []string{"dst-a", "dst-b", "src"}, scopedNamespaces(wm, secretsGVR))

	wm.CleanupStaleDownstreams("clone-secret", nil, []*unstructured.Unstructured{first})
	assert.Equal(t, []string{"dst-a", "src"}, scopedNamespaces(wm, secretsGVR), "dst-b holds no cached object any more")

	// invalidating an entry replaces it, which keeps its watches and its source index
	wm.InvalidateDownstreams("clone-secret", nil)
	assert.Equal(t, []string{"dst-a", "src"}, scopedNamespaces(wm, secretsGVR))
	wm.lock.Lock()
	assert.Contains(t, wm.dynamicWatchers[secretsGVR].scoped.bySource["src-uid"], types.UID("ds-a"))
	wm.lock.Unlock()

	// an invalidated entry is dropped when its downstream is deleted, and so is its watch
	wm.handleDelete(first, secretsGVR)
	wm.lock.Lock()
	assert.Empty(t, wm.dynamicWatchers[secretsGVR].scoped.watches)
	assert.Empty(t, wm.dynamicWatchers[secretsGVR].scoped.refs)
	wm.lock.Unlock()
}

// Removing one policy stops the watches only its downstreams needed. Another policy generating the
// same kind keeps its own.
func TestNamespacedWatches_RemoveWatchersForPolicySharingTheKind(t *testing.T) {
	t.Parallel()
	first := clonedSecret("ds-a", "dst-a", "src-a")
	second := clonedSecret("ds-b", "dst-b", "src-b")
	wm, _ := newSecretWatchManager(t, true)
	require.NoError(t, wm.SyncWatchers("first", nil, []*unstructured.Unstructured{first}, false))
	require.NoError(t, wm.SyncWatchers("second", nil, []*unstructured.Unstructured{second}, false))
	require.Equal(t, []string{"dst-a", "dst-b", "src-a", "src-b"}, scopedNamespaces(wm, secretsGVR))

	wm.RemoveWatchersForPolicy("first", false)
	assert.Equal(t, []string{"dst-b", "src-b"}, scopedNamespaces(wm, secretsGVR))

	wm.ForgetDownstreamUID("second", "ds-b")
	wm.lock.Lock()
	defer wm.lock.Unlock()
	_, exists := wm.dynamicWatchers[secretsGVR]
	assert.False(t, exists, "the last reference stops every watch of the kind")
}

// A namespace whose watch cannot start is left out, and the next registration tries it again.
// The other namespaces are watched meanwhile.
func TestNamespacedWatches_FailedStartIsRetriedOnTheNextRegistration(t *testing.T) {
	t.Parallel()
	first := clonedSecret("ds-a", "dst-a", "src")
	wm, dyn := newSecretWatchManager(t, true)
	var mu sync.Mutex
	forbidden := true
	dyn.PrependReactor("list", "secrets", func(action clienttesting.Action) (bool, runtime.Object, error) {
		mu.Lock()
		defer mu.Unlock()
		if forbidden && action.GetNamespace() == "src" {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "", errors.New("no Role in src"))
		}
		return false, nil, nil
	})
	assert.Error(t, wm.SyncWatchers("clone-secret", nil, []*unstructured.Unstructured{first}, false))
	assert.Equal(t, []string{"dst-a"}, scopedNamespaces(wm, secretsGVR))

	mu.Lock()
	forbidden = false
	mu.Unlock()
	require.NoError(t, wm.SyncWatchers("clone-secret", nil, []*unstructured.Unstructured{first}, false))
	assert.Equal(t, []string{"dst-a", "src"}, scopedNamespaces(wm, secretsGVR))
}

func TestNamespacedWatches_RestartsAnEndedWatch(t *testing.T) {
	t.Parallel()
	first := clonedSecret("ds-a", "dst-a", "src")
	wm, _ := newSecretWatchManager(t, true, first.DeepCopy())
	require.NoError(t, wm.SyncWatchers("clone-secret", nil, []*unstructured.Unstructured{first}, false))

	wm.lock.Lock()
	ended := wm.dynamicWatchers[secretsGVR].scoped.watches["dst-a"]
	wm.lock.Unlock()
	require.NotNil(t, ended)
	ended.Stop()
	require.Eventually(t, func() bool {
		return !slices.Contains(scopedNamespaces(wm, secretsGVR), "dst-a")
	}, 2*time.Second, 10*time.Millisecond)

	second := clonedSecret("ds-b", "dst-b", "src")
	require.NoError(t, wm.SyncWatchers("clone-secret", nil, []*unstructured.Unstructured{first, second}, false))
	assert.Equal(t, []string{"dst-a", "dst-b", "src"}, scopedNamespaces(wm, secretsGVR))
	wm.lock.Lock()
	defer wm.lock.Unlock()
	assert.Len(t, wm.dynamicWatchers[secretsGVR].metadataCache, 2)
}

// Registrations, handler calls and removals run concurrently in the controller. The reference
// counts must come back to zero with no watch left. Run it with -race.
func TestNamespacedWatches_ConcurrentRegistrationsAndEvents(t *testing.T) {
	t.Parallel()
	wm, _ := newSecretWatchManager(t, true)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			policy := fmt.Sprintf("policy-%d", i)
			uid := types.UID(fmt.Sprintf("ds-%d", i))
			downstream := clonedSecret(uid, fmt.Sprintf("dst-%d", i%3), "src")
			for range 10 {
				assert.NoError(t, wm.SyncWatchers(policy, nil, []*unstructured.Unstructured{downstream}, false))
				wm.handleUpdate(cloneSource(), secretsGVR)
				wm.handleUpdate(downstream, secretsGVR)
				wm.ForgetDownstreamUID(policy, uid)
			}
		}()
	}
	wg.Wait()
	wm.lock.Lock()
	defer wm.lock.Unlock()
	assert.Empty(t, wm.dynamicWatchers, "every reference ended")
}
