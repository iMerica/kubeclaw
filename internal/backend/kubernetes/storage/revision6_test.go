package storage

import (
	"context"
	"testing"

	ateapi "github.com/iMerica/kubeclaw/internal/backend/kubernetes/internal/ateapiv1"
)

func TestW4P04Rev6_SnapshotURIBoundToActor(t *testing.T) {
	bad := map[string]string{
		"reviewer_scope_prefix_itself": "s3://" + b2Bucket + "/atespaces",
		"scope_prefix_trailing_slash":  "s3://" + b2Bucket + "/atespaces/",
		"atespace_root":                "s3://" + b2Bucket + "/atespaces/kc-as",
		"other_atespace":               "s3://" + b2Bucket + "/atespaces/other-as/actors/uid-1/snapshots/snap-2",
		"other_actor_uid":              "s3://" + b2Bucket + "/atespaces/kc-as/actors/uid-2/snapshots/snap-2",
		"actor_root":                   "s3://" + b2Bucket + "/atespaces/kc-as/actors/uid-1",
		"snapshots_root":               "s3://" + b2Bucket + "/atespaces/kc-as/actors/uid-1/snapshots",
	}
	for name, uri := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := snapshotPrefixFromURI(uri, b2Bucket, b2Prefix, "kc-as", "kc-actor", "uid-1"); err == nil {
				t.Fatal("accepted out-of-actor snapshot URI")
			}
			h := newB2Harness(t)
			h.s3.objects[b2SnapPrefix+"/pages.img"] = []byte("x")
			h.fake.actor = b2Actor(ateapi.ActorState_ACTOR_STATE_SUSPENDED, b2Snap(1, uri, ateapi.SnapshotStorageState_SNAPSHOT_STORAGE_STATE_COMPLETED))
			if _, err := h.client(t, nil).GetSnapshotBundle(context.Background(), b2Ref()); err == nil {
				t.Fatal("GetSnapshotBundle accepted out-of-actor snapshot URI")
			}
		})
	}
	for name, id := range map[string][3]string{"empty_uid": {"kc-as", "kc-actor", ""}, "slash_uid": {"kc-as", "kc-actor", "a/b"}, "empty_atespace": {"", "kc-actor", "uid-1"}} {
		t.Run(name, func(t *testing.T) {
			if _, err := snapshotPrefixFromURI("s3://"+b2Bucket+"/"+b2SnapPrefix, b2Bucket, b2Prefix, id[0], id[1], id[2]); err == nil {
				t.Fatal("accepted unbound identity")
			}
		})
	}
	if p, err := snapshotPrefixFromURI("s3://"+b2Bucket+"/"+b2SnapPrefix, b2Bucket, b2Prefix, "kc-as", "kc-actor", "uid-1"); err != nil || p != b2SnapPrefix+"/" {
		t.Fatalf("valid URI: %q %v", p, err)
	}
}
