package ngap

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/aper"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas"
	"github.com/free5gc/nas/nasMessage"
	"github.com/free5gc/ngap"
	"github.com/free5gc/ngap/ngapType"
	"github.com/free5gc/openapi/models"
)

// #WNC STMSI-FALLBACK
// restartMobilityRegInitialUEMessage is the InitialUEMessage that the MTK UE sent after free5gc
// restarted while the UE kept running. It was captured from the AMF trace log ("Packet content:")
// in a live test. The NAS-PDU is a Registration Request of type mobility registration updating
// (0x72) with the old 5G-GUTI 466-11-cafe00-00000001. The message has no NGAP IE "5G-S-TMSI".
var restartMobilityRegInitialUEMessage = []byte{
	0x00, 0x0f, 0x40, 0x46, 0x00, 0x00, 0x05, 0x00, 0x55, 0x00, 0x04, 0x80, 0x01, 0x00, 0x01, 0x00,
	0x26, 0x00, 0x16, 0x15, 0x7e, 0x00, 0x41, 0x72, 0x00, 0x0b, 0xf2, 0x64, 0xf6, 0x11, 0xca, 0xfe,
	0x00, 0x00, 0x00, 0x00, 0x01, 0x2e, 0x02, 0xf0, 0xf0, 0x00, 0x79, 0x00, 0x13, 0x50, 0x13, 0x20,
	0x06, 0x00, 0x00, 0x00, 0x00, 0x10, 0x13, 0x20, 0x06, 0x00, 0x00, 0x01, 0xee, 0x95, 0x46, 0x6c,
	0x00, 0x5a, 0x40, 0x01, 0x18, 0x00, 0x70, 0x40, 0x01, 0x00,
}

// #WNC STMSI-FALLBACK
// TestReplayRestartMobilityRegistration feeds restartMobilityRegInitialUEMessage to the AMF and checks
// which NGAP messages the AMF sends back to the gNB, with and without the fallback.
// Each case allocates an AMF-UE-NGAP-ID from the package-level amfUeNGAPIDGenerator, which never
// resets and does not hand out a freed ID again right away. TestHandleInitialUEMessage in
// handler_test.go expects the IDs to start at 1, so this file is named
// handler_wnc_stmsi_fallback_test.go: Go runs test files in file-name order, and this name sorts
// after handler_test.go.
func TestReplayRestartMobilityRegistration(t *testing.T) {
	savedConfig := factory.AmfConfig
	defer func() { factory.AmfConfig = savedConfig }()

	tests := []struct {
		name         string
		fallbackList []string
		trustGuti    bool
		storeContext bool
		wantProcs    []int64
		wantCause    int
	}{
		{
			// trustGutiInNasIdentityFallback situation 1: nothing matches, so trust changes nothing.
			name: "trust on, no stored context (situation 1): Registration Reject #10, then release",
			fallbackList: []string{
				factory.NasIdFallbackServiceRequest,
				factory.NasIdFallbackMobilityRegistrationUpdating,
			},
			trustGuti: true,
			wantProcs: []int64{
				ngapType.ProcedureCodeDownlinkNASTransport,
				ngapType.ProcedureCodeUEContextRelease,
			},
			wantCause: ngapType.CausePresentNas,
		},
		{
			// trustGutiInNasIdentityFallback situation 2 with the switch off: stock code ignores the
			// stored context.
			name: "trust off, stored context (situation 2, stock): Registration Reject #10, then release",
			fallbackList: []string{
				factory.NasIdFallbackServiceRequest,
				factory.NasIdFallbackMobilityRegistrationUpdating,
			},
			storeContext: true,
			wantProcs: []int64{
				ngapType.ProcedureCodeDownlinkNASTransport,
				ngapType.ProcedureCodeUEContextRelease,
			},
			wantCause: ngapType.CausePresentNas,
		},
		{
			// Registration Reject #10 tells the UE to start a new Initial Registration.
			name: "mobilityRegistrationUpdating listed: Registration Reject #10, then release",
			fallbackList: []string{
				factory.NasIdFallbackServiceRequest,
				factory.NasIdFallbackMobilityRegistrationUpdating,
			},
			wantProcs: []int64{
				ngapType.ProcedureCodeDownlinkNASTransport,
				ngapType.ProcedureCodeUEContextRelease,
			},
			wantCause: ngapType.CausePresentNas,
		},
		{
			// Same NGAP messages as the live AMF sent before the fix: the UE gets no NAS answer and
			// retries.
			name:         "mobilityRegistrationUpdating not listed: ErrorIndication, then release",
			fallbackList: []string{factory.NasIdFallbackServiceRequest},
			wantProcs: []int64{
				ngapType.ProcedureCodeErrorIndication,
				ngapType.ProcedureCodeUEContextRelease,
			},
			wantCause: ngapType.CausePresentProtocol,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{
				NasIdentityFallbackIfNgapSTmsiMissing: tt.fallbackList,
				TrustGutiInNasIdentityFallback:        tt.trustGuti,
			}}
			NewAmfContext(amf_context.GetSelf())
			if tt.storeContext {
				storeCapturedGutiUeContext()
			}
			connStub := new(ngaptesting.SctpConnStub)
			ran := NewAmfRan(connStub)

			pdu, err := ngap.Decoder(restartMobilityRegInitialUEMessage)
			require.NoError(t, err)
			handlerInitialUEMessage(ran, pdu, pdu.InitiatingMessage)

			require.Len(t, connStub.MsgList, len(tt.wantProcs))
			for i, raw := range connStub.MsgList {
				sent, decodeErr := ngap.Decoder(raw)
				require.NoError(t, decodeErr)
				require.NotNil(t, sent.InitiatingMessage)
				require.Equal(t, tt.wantProcs[i], sent.InitiatingMessage.ProcedureCode.Value)

				switch sent.InitiatingMessage.ProcedureCode.Value {
				case ngapType.ProcedureCodeDownlinkNASTransport:
					for _, ie := range sent.InitiatingMessage.Value.DownlinkNASTransport.ProtocolIEs.List {
						if ie.Value.Present == ngapType.DownlinkNASTransportIEsPresentNASPDU {
							// 7e 00 = plain 5GMM, 44 = Registration Reject, 0a = cause #10
							require.Equal(t, []byte{0x7e, 0x00, 0x44, 0x0a}, []byte(ie.Value.NASPDU.Value[:4]))
						}
					}
				case ngapType.ProcedureCodeUEContextRelease:
					for _, ie := range sent.InitiatingMessage.Value.UEContextReleaseCommand.ProtocolIEs.List {
						if ie.Value.Present == ngapType.UEContextReleaseCommandIEsPresentCause {
							require.Equal(t, tt.wantCause, ie.Value.Cause.Present)
						}
					}
				}
			}
		})
	}
}

// #WNC STMSI-FALLBACK
func TestGetNasIdentityFallbackCase(t *testing.T) {
	tests := []struct {
		name           string
		nasMsgType     uint8
		regReqType     uint8
		wantOk         bool
		wantConfigName string
		wantLogTag     string
	}{
		{
			name:           "Service Request",
			nasMsgType:     nas.MsgTypeServiceRequest,
			wantOk:         true,
			wantConfigName: factory.NasIdFallbackServiceRequest,
			wantLogTag:     "SERVICE-REQ",
		},
		{
			name:           "Registration Request, mobility registration updating",
			nasMsgType:     nas.MsgTypeRegistrationRequest,
			regReqType:     nasMessage.RegistrationType5GSMobilityRegistrationUpdating,
			wantOk:         true,
			wantConfigName: factory.NasIdFallbackMobilityRegistrationUpdating,
			wantLogTag:     "MOBILITY-REG",
		},
		{
			name:           "Registration Request, periodic registration updating",
			nasMsgType:     nas.MsgTypeRegistrationRequest,
			regReqType:     nasMessage.RegistrationType5GSPeriodicRegistrationUpdating,
			wantOk:         true,
			wantConfigName: factory.NasIdFallbackPeriodicRegistrationUpdating,
			wantLogTag:     "PERIODIC-REG",
		},
		{
			name:           "Registration Request, emergency registration",
			nasMsgType:     nas.MsgTypeRegistrationRequest,
			regReqType:     nasMessage.RegistrationType5GSEmergencyRegistration,
			wantOk:         true,
			wantConfigName: factory.NasIdFallbackEmergencyRegistration,
			wantLogTag:     "EMERGENCY-REG",
		},
		{
			name:       "Registration Request, initial registration is handled by stock code",
			nasMsgType: nas.MsgTypeRegistrationRequest,
			regReqType: nasMessage.RegistrationType5GSInitialRegistration,
		},
		{
			name:           "Deregistration Request (UE originating)",
			nasMsgType:     nas.MsgTypeDeregistrationRequestUEOriginatingDeregistration,
			wantOk:         true,
			wantConfigName: factory.NasIdFallbackDeregistrationRequest,
			wantLogTag:     "DEREG-REQ",
		},
		{
			name:       "5GMM Status has no fallback",
			nasMsgType: nas.MsgTypeStatus5GMM,
		},
		{
			name:       "NAS-PDU that did not decode",
			nasMsgType: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := getNasIdentityFallbackCase(tt.nasMsgType, tt.regReqType)
			require.Equal(t, tt.wantOk, ok)
			require.Equal(t, tt.wantConfigName, got.configName)
			require.Equal(t, tt.wantLogTag, got.logTag)
		})
	}
}

// #WNC STMSI-FALLBACK/TRUST-GUTI
// capturedGuti is the 5G-GUTI inside restartMobilityRegInitialUEMessage.
const capturedGuti = "46611cafe0000000001"

// #WNC STMSI-FALLBACK/TRUST-GUTI
// storeCapturedGutiUeContext adds an AmfUe that holds capturedGuti, as if the AMF had registered the UE
// earlier and had not restarted. Call it after NewAmfContext, which empties the UE pool.
func storeCapturedGutiUeContext() *amf_context.AmfUe {
	ue := amf_context.GetSelf().NewAmfUe("imsi-310260000013069")
	ue.Guti = capturedGuti
	return ue
}

// #WNC STMSI-FALLBACK/TRUST-GUTI
// TestTrustFallbackGuti checks the decision for trustGutiInNasIdentityFallback situations 2 and 3:
// the AMF still holds the context. A full replay of those situations would go on to
// authentication and call the NRF and AUSF, so this test stops at the decision.
func TestTrustFallbackGuti(t *testing.T) {
	savedConfig := factory.AmfConfig
	defer func() { factory.AmfConfig = savedConfig }()

	NewAmfContext(amf_context.GetSelf())
	stored := storeCapturedGutiUeContext()
	ran := NewAmfRan(new(ngaptesting.SctpConnStub))
	ranUe := &amf_context.RanUe{Log: logger.NgapLog.WithField(logger.FieldRanAddr, "127.0.0.1")}

	// Switch on, the AMF holds the context: findAmfUe finds it and the AMF uses it.
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{
		TrustGutiInNasIdentityFallback: true,
	}}
	amfUe, ok := findAmfUe(ran, capturedGuti, "5G-GUTI")
	require.True(t, ok)
	require.Same(t, stored, amfUe)
	require.True(t, trustFallbackGuti(ranUe, capturedGuti, amfUe, ok))

	// Same AMF ID and 5G-TMSI under another PLMN: the full-GUTI match finds nothing.
	_, ok = findAmfUe(ran, "20893cafe0000000001", "5G-GUTI")
	require.False(t, ok)

	// Switch off: the AMF does not use the context, although findAmfUe found it.
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	amfUe, ok = findAmfUe(ran, capturedGuti, "5G-GUTI")
	require.True(t, ok)
	require.False(t, trustFallbackGuti(ranUe, capturedGuti, amfUe, ok))
}

// #WNC STMSI-FALLBACK/DEREG-REQ
// airplaneModeDeregInitialUEMessage is the InitialUEMessage that the MTK UE sent from idle when
// airplane mode was turned on. It was captured from the AMF trace log ("Packet content:") in a
// live test. The NAS-PDU is integrity protected (security header type 0x01, MAC 281b84da, sequence number 0x0c) and holds a
// Deregistration Request (0x45) with octet 0x19: ngKSI 1, switch-off 1, access type 3GPP. Its
// 5G-GUTI is capturedGuti. The message has no NGAP IE "5G-S-TMSI".
var airplaneModeDeregInitialUEMessage = []byte{
	0x00, 0x0f, 0x40, 0x49, 0x00, 0x00, 0x05, 0x00, 0x55, 0x00, 0x04, 0x80, 0x01, 0x00, 0x03, 0x00,
	0x26, 0x00, 0x19, 0x18, 0x7e, 0x01, 0x28, 0x1b, 0x84, 0xda, 0x0c, 0x7e, 0x00, 0x45, 0x19, 0x00,
	0x0b, 0xf2, 0x64, 0xf6, 0x11, 0xca, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x79, 0x00, 0x13,
	0x50, 0x13, 0x20, 0x06, 0x00, 0x00, 0x00, 0x00, 0x10, 0x13, 0x20, 0x06, 0x00, 0x00, 0x01, 0xee,
	0x96, 0xda, 0x89, 0x00, 0x5a, 0x40, 0x01, 0x18, 0x00, 0x70, 0x40, 0x01, 0x00,
}

// #WNC STMSI-FALLBACK/DEREG-REQ
// TestReplayAirplaneModeDeregistration feeds airplaneModeDeregInitialUEMessage to the AMF and
// checks the NGAP messages the AMF sends back and the GMM state of the stored UE context
// afterwards. The stored context has no NAS keys, so the MAC check always fails here. The live
// test had the real keys and logged DEREG-MAC-OK. The stored context has no SM context, no AM policy
// association and ContextValid false, so the deregistration makes no SBI call.
func TestReplayAirplaneModeDeregistration(t *testing.T) {
	savedConfig := factory.AmfConfig
	defer func() { factory.AmfConfig = savedConfig }()

	withDereg := []string{
		factory.NasIdFallbackServiceRequest,
		factory.NasIdFallbackMobilityRegistrationUpdating,
		factory.NasIdFallbackDeregistrationRequest,
	}
	tests := []struct {
		name           string
		fallbackList   []string
		trustGuti      bool
		requireMac     bool
		storeContext   bool
		wantProcs      []int64
		wantCause      int
		wantNasCause   aper.Enumerated
		wantRegistered bool
	}{
		{
			name: "deregistrationRequest not listed: ErrorIndication, then release (the bug seen live)",
			fallbackList: []string{
				factory.NasIdFallbackServiceRequest,
				factory.NasIdFallbackMobilityRegistrationUpdating,
			},
			trustGuti:    true,
			requireMac:   true,
			storeContext: true,
			wantProcs: []int64{
				ngapType.ProcedureCodeErrorIndication,
				ngapType.ProcedureCodeUEContextRelease,
			},
			wantCause:      ngapType.CausePresentProtocol,
			wantRegistered: true,
		},
		{
			name:           "listed, trust off, stored context: release only, context stays registered",
			fallbackList:   withDereg,
			requireMac:     true,
			storeContext:   true,
			wantProcs:      []int64{ngapType.ProcedureCodeUEContextRelease},
			wantCause:      ngapType.CausePresentNas,
			wantNasCause:   ngapType.CauseNasPresentNormalRelease,
			wantRegistered: true,
		},
		{
			name:         "listed, trust on, no stored context (situation 1): release only",
			fallbackList: withDereg,
			trustGuti:    true,
			requireMac:   true,
			wantProcs:    []int64{ngapType.ProcedureCodeUEContextRelease},
			wantCause:    ngapType.CausePresentNas,
			wantNasCause: ngapType.CauseNasPresentNormalRelease,
		},
		{
			name:           "listed, trust on, stored context, MAC failed, requireMac true: DEREG-MAC-FAILED",
			fallbackList:   withDereg,
			trustGuti:      true,
			requireMac:     true,
			storeContext:   true,
			wantProcs:      []int64{ngapType.ProcedureCodeUEContextRelease},
			wantCause:      ngapType.CausePresentNas,
			wantNasCause:   ngapType.CauseNasPresentNormalRelease,
			wantRegistered: true,
		},
		{
			name:         "listed, trust on, stored context, MAC failed, requireMac false: deregistered",
			fallbackList: withDereg,
			trustGuti:    true,
			storeContext: true,
			wantProcs:    []int64{ngapType.ProcedureCodeUEContextRelease},
			wantCause:    ngapType.CausePresentNas,
			wantNasCause: ngapType.CauseNasPresentDeregister,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{
				NasIdentityFallbackIfNgapSTmsiMissing:          tt.fallbackList,
				TrustGutiInNasIdentityFallback:                 tt.trustGuti,
				RequireMacForNasIdentityFallbackDeregistration: tt.requireMac,
			}}
			NewAmfContext(amf_context.GetSelf())
			var stored *amf_context.AmfUe
			if tt.storeContext {
				stored = storeCapturedGutiUeContext()
				stored.State[models.AccessType__3_GPP_ACCESS].Set(amf_context.Registered)
			}
			connStub := new(ngaptesting.SctpConnStub)
			ran := NewAmfRan(connStub)

			pdu, err := ngap.Decoder(airplaneModeDeregInitialUEMessage)
			require.NoError(t, err)
			handlerInitialUEMessage(ran, pdu, pdu.InitiatingMessage)

			require.Len(t, connStub.MsgList, len(tt.wantProcs))
			for i, raw := range connStub.MsgList {
				sent, decodeErr := ngap.Decoder(raw)
				require.NoError(t, decodeErr)
				require.NotNil(t, sent.InitiatingMessage)
				require.Equal(t, tt.wantProcs[i], sent.InitiatingMessage.ProcedureCode.Value)
				if sent.InitiatingMessage.ProcedureCode.Value != ngapType.ProcedureCodeUEContextRelease {
					continue
				}
				for _, ie := range sent.InitiatingMessage.Value.UEContextReleaseCommand.ProtocolIEs.List {
					if ie.Value.Present != ngapType.UEContextReleaseCommandIEsPresentCause {
						continue
					}
					require.Equal(t, tt.wantCause, ie.Value.Cause.Present)
					if tt.wantCause == ngapType.CausePresentNas {
						require.Equal(t, tt.wantNasCause, ie.Value.Cause.Nas.Value)
					}
				}
			}
			if stored != nil {
				require.Equal(t, tt.wantRegistered,
					stored.State[models.AccessType__3_GPP_ACCESS].Is(amf_context.Registered))
			}
		})
	}
}

// #WNC GUTI-PLMN/S-TMSI-LOOKUP
// TestFindAmfUeBySTmsiAnyServedGuami checks that findAmfUe finds a UE by its 5G-S-TMSI whichever
// served GUAMI its 5G-GUTI uses. Stock code tried only ServedGuamiList[0], so a UE on the 310-260
// GUAMI (cafe03) got Service Reject.
func TestFindAmfUeBySTmsiAnyServedGuami(t *testing.T) {
	NewAmfContext(amf_context.GetSelf())
	amfSelf := amf_context.GetSelf()
	amfSelf.ServedGuamiList = []models.Guami{
		{PlmnId: &models.PlmnIdNid{Mcc: "466", Mnc: "11"}, AmfId: "cafe00"},
		{PlmnId: &models.PlmnIdNid{Mcc: "310", Mnc: "260"}, AmfId: "cafe03"},
	}
	ueOn310260 := amfSelf.NewAmfUe("imsi-310260000013069")
	ueOn310260.Guti = "310260cafe0300000005"
	ueOn46611 := amfSelf.NewAmfUe("imsi-466110000000001")
	ueOn46611.Guti = "46611cafe0000000006"
	ran := NewAmfRan(new(ngaptesting.SctpConnStub))

	// 5G-S-TMSI = AMF Set ID + AMF Pointer (fe03 for cafe03, fe00 for cafe00) + 5G-TMSI
	amfUe, ok := findAmfUe(ran, "fe0300000005", "5G-S-TMSI")
	require.True(t, ok)
	require.Same(t, ueOn310260, amfUe)

	amfUe, ok = findAmfUe(ran, "fe0000000006", "5G-S-TMSI")
	require.True(t, ok)
	require.Same(t, ueOn46611, amfUe)

	_, ok = findAmfUe(ran, "fe0300000099", "5G-S-TMSI")
	require.False(t, ok)
}
