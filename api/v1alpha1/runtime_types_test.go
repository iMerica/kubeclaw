package v1alpha1

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func int32Ptr(v int32) *int32 { return &v }
func boolPtr(v bool) *bool    { return &v }

func TestValidateRuntimeSpec(t *testing.T) {
	tests := []struct {
		name       string
		rt         RuntimeSpec
		iso        IsolationSpec
		scale      ScaleSpec
		wantErr    bool
		wantReason CapabilityErrorReason
	}{
		{
			name:    "defaults (empty structs)",
			rt:      RuntimeSpec{},
			iso:     IsolationSpec{},
			scale:   ScaleSpec{},
			wantErr: false,
		},
		{
			name:    "local sandboxed example",
			rt:      RuntimeSpec{Target: RuntimeTargetLocal},
			iso:     IsolationSpec{Level: IsolationLevelSandboxed},
			scale:   ScaleSpec{MinReady: int32Ptr(1), MaxSessions: int32Ptr(5), IdleSuspend: boolPtr(false)},
			wantErr: false,
		},
		{
			name:    "production kubernetes strict example",
			rt:      RuntimeSpec{Target: RuntimeTargetKubernetes},
			iso:     IsolationSpec{Level: IsolationLevelStrict},
			scale:   ScaleSpec{MinReady: int32Ptr(1), MaxSessions: int32Ptr(50), IdleSuspend: boolPtr(false)},
			wantErr: false,
		},
		{
			name:    "kubernetes sandboxed with idleSuspend opt-in and minReady 0",
			rt:      RuntimeSpec{Target: RuntimeTargetKubernetes},
			iso:     IsolationSpec{Level: IsolationLevelSandboxed},
			scale:   ScaleSpec{MinReady: int32Ptr(0), MaxSessions: int32Ptr(10), IdleSuspend: boolPtr(true)},
			wantErr: false,
		},
		{
			name:    "minReady equals maxSessions",
			rt:      RuntimeSpec{Target: RuntimeTargetLocal},
			iso:     IsolationSpec{Level: IsolationLevelSandboxed},
			scale:   ScaleSpec{MinReady: int32Ptr(1), MaxSessions: int32Ptr(1)},
			wantErr: false,
		},
		{
			name:       "unsupported runtime target",
			rt:         RuntimeSpec{Target: RuntimeTarget("cloud-vm")},
			iso:        IsolationSpec{Level: IsolationLevelSandboxed},
			scale:      ScaleSpec{},
			wantErr:    true,
			wantReason: CapabilityErrorUnsupportedTarget,
		},
		{
			name:       "unsandboxed isolation rejected fail-closed",
			rt:         RuntimeSpec{Target: RuntimeTargetLocal},
			iso:        IsolationSpec{Level: IsolationLevel("unsandboxed")},
			scale:      ScaleSpec{},
			wantErr:    true,
			wantReason: CapabilityErrorUnsupportedIsolation,
		},
		{
			name:       "privileged isolation rejected fail-closed",
			rt:         RuntimeSpec{Target: RuntimeTargetKubernetes},
			iso:        IsolationSpec{Level: IsolationLevel("none")},
			scale:      ScaleSpec{},
			wantErr:    true,
			wantReason: CapabilityErrorUnsupportedIsolation,
		},
		{
			name:       "negative minReady rejected",
			rt:         RuntimeSpec{Target: RuntimeTargetLocal},
			iso:        IsolationSpec{Level: IsolationLevelSandboxed},
			scale:      ScaleSpec{MinReady: int32Ptr(-1)},
			wantErr:    true,
			wantReason: CapabilityErrorInvalidScale,
		},
		{
			name:       "zero maxSessions rejected",
			rt:         RuntimeSpec{Target: RuntimeTargetLocal},
			iso:        IsolationSpec{Level: IsolationLevelSandboxed},
			scale:      ScaleSpec{MaxSessions: int32Ptr(0)},
			wantErr:    true,
			wantReason: CapabilityErrorInvalidScale,
		},
		{
			name:       "minReady greater than maxSessions rejected",
			rt:         RuntimeSpec{Target: RuntimeTargetKubernetes},
			iso:        IsolationSpec{Level: IsolationLevelStrict},
			scale:      ScaleSpec{MinReady: int32Ptr(5), MaxSessions: int32Ptr(2)},
			wantErr:    true,
			wantReason: CapabilityErrorInvalidScale,
		},
		{
			name:       "idleSuspend true with minReady >= 1 rejected",
			rt:         RuntimeSpec{Target: RuntimeTargetKubernetes},
			iso:        IsolationSpec{Level: IsolationLevelSandboxed},
			scale:      ScaleSpec{MinReady: int32Ptr(1), MaxSessions: int32Ptr(10), IdleSuspend: boolPtr(true)},
			wantErr:    true,
			wantReason: CapabilityErrorIncompatibleCombination,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateRuntimeSpec(tc.rt, tc.iso, tc.scale)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("expected nil error, got %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected CapabilityError(%s), got nil", tc.wantReason)
			}
			var capErr *CapabilityError
			if !errors.As(err, &capErr) {
				t.Fatalf("expected *CapabilityError, got %T: %v", err, err)
			}
			if capErr.Reason != tc.wantReason {
				t.Fatalf("expected reason %q, got %q (err: %v)", tc.wantReason, capErr.Reason, err)
			}
		})
	}
}

func TestRuntimeTypesNoBackendTerms(t *testing.T) {
	data, err := os.ReadFile("runtime_types.go")
	if err != nil {
		t.Fatalf("read runtime_types.go: %v", err)
	}
	lower := strings.ToLower(string(data))
	forbidden := []string{
		"runtimeclass",
		"actor",
		"workerpool",
		"gvisor",
		"docker",
		"sbx",
		"kagent",
	}
	for _, term := range forbidden {
		if strings.Contains(lower, term) {
			t.Errorf("runtime_types.go contains forbidden backend term %q", term)
		}
	}
}
