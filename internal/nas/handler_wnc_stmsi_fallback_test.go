package nas

import (
	"testing"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/amf/internal/nas/nas_security"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas"
)

// #WNC STMSI-FALLBACK/DEREG-REQ
// TestGetNas5GSMobileIdentityDeregistration checks that the NAS identity fallback can read the
// 5G-GUTI from a Deregistration Request. The NAS-PDU is a plain Deregistration Request
// (message type 0x45), ngKSI 0, switch-off 0, access type 3GPP, with the 5G-GUTI
// 466-11-cafe00-00000001 that the MTK UE sent in a live test.
func TestGetNas5GSMobileIdentityDeregistration(t *testing.T) {
	nasPdu := []byte{
		0x7e, 0x00, 0x45, 0x01, 0x00, 0x0b, 0xf2, 0x64, 0xf6, 0x11, 0xca, 0xfe,
		0x00, 0x00, 0x00, 0x00, 0x01,
	}
	msg, err := nas_security.DecodePlainNasNoIntegrityCheck(nasPdu)
	require.NoError(t, err)
	require.NotNil(t, msg.GmmMessage)

	id, idType, err := GetNas5GSMobileIdentity(msg.GmmMessage)
	require.NoError(t, err)
	require.Equal(t, "5G-GUTI", idType)
	require.Equal(t, "46611cafe0000000001", id)
}

// #WNC STMSI-FALLBACK/DEREG-MAC
// TestBlockFallbackDeregistration checks requireMacForNasIdentityFallbackDeregistration. Only a
// Deregistration Request in an InitialUEMessage that used the NAS identity fallback, and that
// failed the NAS integrity check, is blocked, and only when the switch is true.
func TestBlockFallbackDeregistration(t *testing.T) {
	savedConfig := factory.AmfConfig
	defer func() { factory.AmfConfig = savedConfig }()

	tests := []struct {
		name           string
		usedFallback   bool
		initialMessage bool
		msgType        uint8
		macFailed      bool
		requireMac     bool
		want           bool
	}{
		{
			name:           "fallback, MAC failed, switch true: DEREG-MAC-FAILED, blocked",
			usedFallback:   true,
			initialMessage: true,
			msgType:        nas.MsgTypeDeregistrationRequestUEOriginatingDeregistration,
			macFailed:      true,
			requireMac:     true,
			want:           true,
		},
		{
			name:           "fallback, MAC failed, switch false: DEREG-MAC-NOT-REQUIRED, handled",
			usedFallback:   true,
			initialMessage: true,
			msgType:        nas.MsgTypeDeregistrationRequestUEOriginatingDeregistration,
			macFailed:      true,
		},
		{
			name:           "fallback, MAC passed, switch true: DEREG-MAC-OK, handled",
			usedFallback:   true,
			initialMessage: true,
			msgType:        nas.MsgTypeDeregistrationRequestUEOriginatingDeregistration,
			requireMac:     true,
		},
		{
			name:           "NGAP IE 5G-S-TMSI present, MAC failed, switch true: stock, handled",
			initialMessage: true,
			msgType:        nas.MsgTypeDeregistrationRequestUEOriginatingDeregistration,
			macFailed:      true,
			requireMac:     true,
		},
		{
			name:         "later UplinkNASTransport on the same connection: not checked",
			usedFallback: true,
			msgType:      nas.MsgTypeDeregistrationRequestUEOriginatingDeregistration,
			macFailed:    true,
			requireMac:   true,
		},
		{
			name:           "Service Request through the fallback: not checked here",
			usedFallback:   true,
			initialMessage: true,
			msgType:        nas.MsgTypeServiceRequest,
			macFailed:      true,
			requireMac:     true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{
				RequireMacForNasIdentityFallbackDeregistration: tt.requireMac,
			}}
			ranUe := &amf_context.RanUe{
				UsedNasIdentityFallback: tt.usedFallback,
				AmfUe:                   &amf_context.AmfUe{MacFailed: tt.macFailed},
				Log:                     logger.NgapLog.WithField(logger.FieldRanAddr, "127.0.0.1"),
			}
			msg := nas.NewMessage()
			msg.GmmMessage = nas.NewGmmMessage()
			msg.GmmMessage.GmmHeader.SetMessageType(tt.msgType)

			require.Equal(t, tt.want, blockFallbackDeregistration(ranUe, msg, tt.initialMessage))
		})
	}
}
