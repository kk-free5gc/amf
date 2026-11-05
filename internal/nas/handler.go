package nas

import (
	"fmt"

	amf_context "github.com/free5gc/amf/internal/context"
	gmm_common "github.com/free5gc/amf/internal/gmm/common"
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/amf/internal/nas/nas_security"
	ngap_message "github.com/free5gc/amf/internal/ngap/message"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas"
	"github.com/free5gc/ngap/ngapType"
)

func HandleNAS(ranUe *amf_context.RanUe, procedureCode int64, nasPdu []byte, initialMessage bool) {
	amfSelf := amf_context.GetSelf()

	if ranUe == nil {
		logger.NasLog.Error("RanUe is nil")
		return
	}

	if nasPdu == nil {
		ranUe.Log.Error("nasPdu is nil")
		return
	}

	if ranUe.AmfUe == nil {
		// Only the New created RanUE will have no AmfUe in it

		if ranUe.HoldingAmfUe != nil && !ranUe.HoldingAmfUe.CmConnect(ranUe.Ran.AnType) {
			// If the UE is CM-IDLE, there is no RanUE in AmfUe, so here we attach new RanUe to AmfUe.
			gmm_common.AttachRanUeToAmfUeAndReleaseOldIfAny(ranUe.HoldingAmfUe, ranUe)
			ranUe.HoldingAmfUe = nil
		} else {
			// Assume we have an existing UE context in CM-CONNECTED state. (RanUe <-> AmfUe)
			// We will release it if the new UE context has a valid security context(Authenticated) in line 50.
			ranUe.AmfUe = amfSelf.NewAmfUe("")
			gmm_common.AttachRanUeToAmfUeAndReleaseOldIfAny(ranUe.AmfUe, ranUe)
		}
	}

	msg, integrityProtected, err := nas_security.Decode(ranUe.AmfUe, ranUe.Ran.AnType, nasPdu, initialMessage)
	if err != nil {
		ranUe.AmfUe.NASLog.Errorln(err)
		return
	}
	ranUe.AmfUe.NasPduValue = nasPdu
	ranUe.AmfUe.MacFailed = !integrityProtected

	// #WNC STMSI-FALLBACK/DEREG-MAC
	// Stop here, before the GMM state machine moves to DeregistrationInitiated.
	if blockFallbackDeregistration(ranUe, msg, initialMessage) {
		ngap_message.SendUEContextReleaseCommand(ranUe, amf_context.UeContextN2NormalRelease,
			ngapType.CausePresentNas, ngapType.CauseNasPresentNormalRelease)
		return
	}

	if ranUe.AmfUe.SecurityContextIsValid() && ranUe.HoldingAmfUe != nil {
		gmm_common.ClearHoldingRanUe(ranUe.HoldingAmfUe.RanUe[ranUe.Ran.AnType])
		ranUe.HoldingAmfUe = nil
	}

	if errDispatch := Dispatch(ranUe.AmfUe, ranUe.Ran.AnType, procedureCode, msg); errDispatch != nil {
		ranUe.AmfUe.NASLog.Errorf("Handle NAS Error: %v", errDispatch)
	}
}

// #WNC STMSI-FALLBACK/DEREG-MAC
// blockFallbackDeregistration reports whether HandleNAS must drop a Deregistration Request that
// arrived in an InitialUEMessage whose UE identity came from the NAS identity fallback, and logs
// the decision. Stock free5gc never checks the MAC of a Deregistration Request: nas_security.Decode
// accepts an initial one with a failed MAC, and gmm.HandleDeregistrationRequest does not read
// MacFailed. requireMacForNasIdentityFallbackDeregistration adds that check for the fallback case.
func blockFallbackDeregistration(ranUe *amf_context.RanUe, msg *nas.Message, initialMessage bool) bool {
	if !initialMessage || !ranUe.UsedNasIdentityFallback || msg.GmmMessage == nil ||
		msg.GmmMessage.GetMessageType() != nas.MsgTypeDeregistrationRequestUEOriginatingDeregistration {
		return false
	}
	if !ranUe.AmfUe.MacFailed {
		ranUe.Log.Infof("#WNC STMSI-FALLBACK/DEREG-MAC-OK Deregistration Request passed the NAS " +
			"integrity check, so handling it")
		return false
	}
	if !factory.AmfConfig.Configuration.RequireMacForNasIdentityFallbackDeregistration {
		ranUe.Log.Warnf("#WNC STMSI-FALLBACK/DEREG-MAC-NOT-REQUIRED Deregistration Request failed the " +
			"NAS integrity check; requireMacForNasIdentityFallbackDeregistration is false, so handling it " +
			"as stock free5gc does")
		return false
	}
	ranUe.Log.Warnf("#WNC STMSI-FALLBACK/DEREG-MAC-FAILED Deregistration Request failed the NAS " +
		"integrity check; requireMacForNasIdentityFallbackDeregistration is true, so keeping the UE " +
		"context and sending UEContextReleaseCommand")
	return true
}

// Get5GSMobileIdentityFromNASPDU is used to find MobileIdentity from plain nas
// return value is: mobileId, mobileIdType, err
func GetNas5GSMobileIdentity(gmmMessage *nas.GmmMessage) (string, string, error) {
	var err error
	var mobileId, mobileIdType string

	if gmmMessage.GmmHeader.GetMessageType() == nas.MsgTypeRegistrationRequest {
		mobileId, mobileIdType, err = gmmMessage.RegistrationRequest.MobileIdentity5GS.GetMobileIdentity()
	} else if gmmMessage.GmmHeader.GetMessageType() == nas.MsgTypeServiceRequest {
		mobileId, mobileIdType, err = gmmMessage.ServiceRequest.TMSI5GS.Get5GSTMSI()
	} else if gmmMessage.GmmHeader.GetMessageType() == nas.MsgTypeDeregistrationRequestUEOriginatingDeregistration {
		// #WNC STMSI-FALLBACK/DEREG-REQ
		// Read the identity for nasIdentityFallbackIfNgapSTmsiMissing value deregistrationRequest.
		mobileId, mobileIdType, err = gmmMessage.DeregistrationRequestUEOriginatingDeregistration.
			MobileIdentity5GS.GetMobileIdentity()
	} else {
		err = fmt.Errorf("gmmMessageType: [%d] is not RegistrationRequest or ServiceRequest",
			gmmMessage.GmmHeader.GetMessageType())
	}
	return mobileId, mobileIdType, err
}
