/*
 * AMF Configuration Factory
 */

package factory

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/asaskevich/govalidator"
	"github.com/davecgh/go-spew/spew"

	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/openapi/models"
)

const (
	AmfDefaultTLSKeyLogPath   = "./log/amfsslkey.log"
	AmfDefaultCertPemPath     = "./cert/amf.pem"
	AmfDefaultPrivateKeyPath  = "./cert/amf.key"
	AmfDefaultConfigPath      = "./config/amfcfg.yaml"
	AmfSbiDefaultIPv4         = "127.0.0.18"
	AmfSbiDefaultPort         = 8000
	AmfSbiDefaultScheme       = "https"
	AmfDefaultNrfUri          = "https://127.0.0.10:8000"
	sctpDefaultNumOstreams    = 3
	sctpDefaultMaxInstreams   = 5
	sctpDefaultMaxAttempts    = 2
	sctpDefaultMaxInitTimeout = 2
	ngapDefaultPort           = 38412
	AmfCallbackResUriPrefix   = "/namf-callback/v1"
	AmfCommResUriPrefix       = "/namf-comm/v1"
	AmfEvtsResUriPrefix       = "/namf-evts/v1"
	AmfLocResUriPrefix        = "/namf-loc/v1"
	AmfMtResUriPrefix         = "/namf-mt/v1"
	AmfOamResUriPrefix        = "/namf-oam/v1"
	AmfMbsComResUriPrefix     = "/namf-mbs-comm/v1"
	AmfMbsBCResUriPrefix      = "/namf-mbs-bc/v1"
)

type Config struct {
	Info          *Info          `yaml:"info" valid:"required"`
	Configuration *Configuration `yaml:"configuration" valid:"required"`
	Logger        *Logger        `yaml:"logger" valid:"required"`
	sync.RWMutex
}

func (c *Config) Validate() (bool, error) {
	if configuration := c.Configuration; configuration != nil {
		if result, err := configuration.validate(); err != nil {
			return result, err
		}
	}

	result, err := govalidator.ValidateStruct(c)
	return result, appendInvalid(err)
}

type Info struct {
	Version     string `yaml:"version,omitempty" valid:"required,in(1.0.9)"`
	Description string `yaml:"description,omitempty" valid:"type(string)"`
}

type Configuration struct {
	AmfName                string            `yaml:"amfName,omitempty" valid:"required, type(string)"`
	NgapIpList             []string          `yaml:"ngapIpList,omitempty" valid:"required"`
	NgapPort               int               `yaml:"ngapPort,omitempty" valid:"optional,port"`
	Sbi                    *Sbi              `yaml:"sbi,omitempty" valid:"required"`
	ServiceNameList        []string          `yaml:"serviceNameList,omitempty" valid:"required"`
	ServedGumaiList        []models.Guami    `yaml:"servedGuamiList,omitempty" valid:"required"`
	SupportTAIList         []models.Tai      `yaml:"supportTaiList,omitempty" valid:"required"`
	PlmnSupportList        []PlmnSupportItem `yaml:"plmnSupportList,omitempty" valid:"required"`
	SupportDnnList         []string          `yaml:"supportDnnList,omitempty" valid:"required"`
	SupportLadnList        []Ladn            `yaml:"supportLadnList,omitempty" valid:"optional"`
	NrfUri                 string            `yaml:"nrfUri,omitempty" valid:"required, url"`
	NrfCertPem             string            `yaml:"nrfCertPem,omitempty" valid:"optional"`
	Security               *Security         `yaml:"security,omitempty" valid:"required"`
	NetworkName            NetworkName       `yaml:"networkName,omitempty" valid:"required"`
	NgapIE                 *NgapIE           `yaml:"ngapIE,omitempty" valid:"optional"`
	NasIE                  *NasIE            `yaml:"nasIE,omitempty" valid:"optional"`
	T3502Value             int               `yaml:"t3502Value,omitempty" valid:"required, type(int)"`
	T3512Value             int               `yaml:"t3512Value,omitempty" valid:"required, type(int)"`
	Non3gppDeregTimerValue int               `yaml:"non3gppDeregTimerValue,omitempty" valid:"-"`
	T3513                  TimerValue        `yaml:"t3513" valid:"required"`
	T3522                  TimerValue        `yaml:"t3522" valid:"required"`
	T3550                  TimerValue        `yaml:"t3550" valid:"required"`
	T3560                  TimerValue        `yaml:"t3560" valid:"required"`
	T3565                  TimerValue        `yaml:"t3565" valid:"required"`
	T3570                  TimerValue        `yaml:"t3570" valid:"required"`
	T3555                  TimerValue        `yaml:"t3555" valid:"required"`
	Locality               string            `yaml:"locality,omitempty" valid:"type(string),optional"`
	SCTP                   *Sctp             `yaml:"sctp,omitempty" valid:"optional"`
	DefaultUECtxReq        bool              `yaml:"defaultUECtxReq,omitempty" valid:"type(bool),optional"`
	// WNC: When true, treat a UE that performs Initial Registration with Follow-On Request
	// = 0 as if it had set Follow-On Request = 1: the AMF keeps the N2/RRC connection after
	// registration instead of releasing it immediately. This prevents UEs that cannot be
	// reconfigured from looping through repeated Initial Registrations before they can set up
	// a default PDU session. The held connection is bounded by the gNB's RRC inactivity timer,
	// exactly like a real FOR=1 UE. Default false = stock behaviour.
	TreatInitialRegAsFollowOn bool `yaml:"treatInitialRegAsFollowOn,omitempty" valid:"type(bool),optional"`
	// #WNC STMSI-FALLBACK/CONFIG
	// NAS messages for which the AMF reads the UE identity from NAS IE "5GS mobile identity"
	// when the InitialUEMessage has no NGAP IE "5G-S-TMSI". Each entry is one of the
	// NasIdFallback* names below. An empty or absent list = stock behaviour (ErrorIndication,
	// then UEContextReleaseCommand). See nasIdentityFallbackIfNgapSTmsiMissing in
	// config/amfcfg.yaml. Replaces the old bool useNasIdentityIfNgapSTmsiMissing.
	NasIdentityFallbackIfNgapSTmsiMissing []string `yaml:"nasIdentityFallbackIfNgapSTmsiMissing,omitempty" valid:"optional"`
	// #WNC STMSI-FALLBACK/TRUST-GUTI
	// When true and the NAS identity fallback read a 5G-GUTI, the AMF uses the stored UE context
	// whose GUTI matches it exactly, instead of treating every 5G-GUTI as unverified. Default
	// false = stock behaviour. See trustGutiInNasIdentityFallback in config/amfcfg.yaml.
	TrustGutiInNasIdentityFallback bool `yaml:"trustGutiInNasIdentityFallback,omitempty" valid:"type(bool),optional"`
	// #WNC STMSI-FALLBACK/DEREG-MAC
	// When true, a Deregistration Request whose identity came from the NAS identity fallback must
	// pass the NAS integrity check. If it fails, the AMF only releases the N2 connection and keeps
	// the UE context. Default false = stock behaviour, which does not check the MAC of a
	// Deregistration Request. See requireMacForNasIdentityFallbackDeregistration in
	// config/amfcfg.yaml.
	RequireMacForNasIdentityFallbackDeregistration bool `yaml:"requireMacForNasIdentityFallbackDeregistration,omitempty" valid:"type(bool),optional"`
	// [WNC] For a PDU Session Establishment Request without S-NSSAI IE: when true, prefer the
	// only Default S-NSSAI if it is in the Allowed NSSAI (TS 23.502 clause 4.3.2.2.1). Default
	// false = stock: the first Allowed S-NSSAI. See preferSubscribedDefaultInAllowedNssai in
	// config/amfcfg.yaml.
	PreferSubscribedDefaultInAllowedNssai bool `yaml:"preferSubscribedDefaultInAllowedNssai,omitempty" valid:"type(bool),optional"`
	// WNC: Controls whether the AMF delivers UE Policy (URSP) to the UE via the DL NAS
	// Transport "Manage UE Policy Command" after registration. This gates every delivery
	// path: the 3GPP PCF flow (UEPolicyControlCreate -> PCF -> N1N2 transparent forward),
	// the legacy direct TriggerUEPolicyDelivery path, and the PCF-notification-driven
	// SendUEPolicyToUE path. Uses a pointer so that an absent field preserves the existing
	// (enabled) behaviour; set `enableUEPolicy: false` to turn UE Policy delivery off.
	EnableUEPolicy *bool `yaml:"enableUEPolicy,omitempty" valid:"type(*bool),optional"`
	// [WNC] Selects how the AMF populates the Allowed NSSAI IE of the Registration
	// Accept. See the AllowedNssaiMode* constants and the
	// AllowAllSubscribedNssaiOnFallback / AllowAllSubscribedNssaiAlways helpers.
	//   ""/"default"          - stock behaviour: the no-Requested-NSSAI fallback
	//                           advertises only the default-indicated subscribed slice.
	//   "allSubscribedNoReq"  - the fallback advertises ALL subscribed slices this AMF
	//                           supports (InPlmnSupportList), not just the default one.
	//   "allSubscribedAlways" - reserved for advertising all subscribed slices even when
	//                           a Requested NSSAI is present; currently behaves like
	//                           "allSubscribedNoReq" (fallback path only).
	// An omitted field defaults to stock behaviour.
	AllowedNssaiMode string `yaml:"allowedNssaiMode,omitempty" valid:"in(default|allSubscribedNoReq|allSubscribedAlways),optional"`
}

// AllowedNssaiMode values for Configuration.AllowedNssaiMode.
const (
	AllowedNssaiModeDefault             = "default"
	AllowedNssaiModeAllSubscribedNoReq  = "allSubscribedNoReq"
	AllowedNssaiModeAllSubscribedAlways = "allSubscribedAlways"
)

// AllowAllSubscribedNssaiOnFallback reports whether the no-Requested-NSSAI fallback
// in handleRequestedNssai should advertise every subscribed S-NSSAI supported by this
// AMF (not just the default-indicated one). True for both allSubscribedNoReq and the
// (future) allSubscribedAlways. Empty/"default" -> false, preserving stock behaviour.
func (c *Configuration) AllowAllSubscribedNssaiOnFallback() bool {
	switch c.AllowedNssaiMode {
	case AllowedNssaiModeAllSubscribedNoReq, AllowedNssaiModeAllSubscribedAlways:
		return true
	default:
		return false
	}
}

// AllowAllSubscribedNssaiAlways reports whether all subscribed slices should be
// advertised even when a Requested NSSAI is present. Reserved for a future change;
// the requested-NSSAI path does not consult it yet.
func (c *Configuration) AllowAllSubscribedNssaiAlways() bool {
	return c.AllowedNssaiMode == AllowedNssaiModeAllSubscribedAlways
}

// UEPolicyEnabled reports whether UE Policy delivery is enabled. When the config field
// is omitted (nil) the feature defaults to enabled to preserve existing behaviour.
func (c *Configuration) UEPolicyEnabled() bool {
	if c.EnableUEPolicy == nil {
		return true
	}
	return *c.EnableUEPolicy
}

type Logger struct {
	Enable       bool   `yaml:"enable" valid:"type(bool)"`
	Level        string `yaml:"level" valid:"required,in(trace|debug|info|warn|error|fatal|panic)"`
	ReportCaller bool   `yaml:"reportCaller" valid:"type(bool)"`
}

func (c *Configuration) validate() (bool, error) {
	if c.NgapIpList != nil {
		var errs govalidator.Errors
		for _, v := range c.NgapIpList {
			if result := govalidator.IsHost(v); !result {
				err := fmt.Errorf("invalid NgapIpList: %s, value should be in the form of IP", v)
				errs = append(errs, err)
			}
		}
		if len(errs) > 0 {
			return false, error(errs)
		}
	}

	if c.Sbi != nil {
		if _, err := c.Sbi.validate(); err != nil {
			return false, err
		}
	}

	if c.ServiceNameList != nil {
		var errs govalidator.Errors
		for _, v := range c.ServiceNameList {
			if v != "namf-comm" && v != "namf-evts" && v != "namf-mt" && v != "namf-loc" && v != "namf-oam" {
				err := fmt.Errorf("invalid ServiceNameList: %s,"+
					" value should be namf-comm or namf-evts or namf-mt or namf-loc or namf-oam", v)
				errs = append(errs, err)
			}
		}
		if len(errs) > 0 {
			return false, error(errs)
		}
	}

	// #WNC STMSI-FALLBACK/CONFIG
	// Reject a misspelled name, so a typo does not silently turn the fallback off.
	if c.NasIdentityFallbackIfNgapSTmsiMissing != nil {
		var errs govalidator.Errors
		for _, v := range c.NasIdentityFallbackIfNgapSTmsiMissing {
			if !isNasIdFallbackName(v) {
				err := fmt.Errorf("invalid NasIdentityFallbackIfNgapSTmsiMissing: %s, value should be %s or %s or %s or %s or %s",
					v, NasIdFallbackServiceRequest, NasIdFallbackMobilityRegistrationUpdating,
					NasIdFallbackPeriodicRegistrationUpdating, NasIdFallbackEmergencyRegistration,
					NasIdFallbackDeregistrationRequest)
				errs = append(errs, err)
			}
		}
		if len(errs) > 0 {
			return false, error(errs)
		}
	}

	if c.ServedGumaiList != nil {
		var errs govalidator.Errors
		for _, v := range c.ServedGumaiList {
			if v.PlmnId == nil {
				return false, fmt.Errorf("ServedGumaiList: PlmnId is nil")
			}
			mcc := v.PlmnId.Mcc
			if result := govalidator.StringMatches(mcc, "^[0-9]{3}$"); !result {
				err := fmt.Errorf("Invalid mcc: %s, should be a 3-digit number", mcc)
				errs = append(errs, err)
			}

			mnc := v.PlmnId.Mnc
			if result := govalidator.StringMatches(mnc, "^[0-9]{2,3}$"); !result {
				err := fmt.Errorf("Invalid mnc: %s, should be a 2 or 3-digit number", mnc)
				errs = append(errs, err)
			}

			amfId := v.AmfId
			if result := govalidator.StringMatches(amfId, "^[A-Fa-f0-9]{6}$"); !result {
				err := fmt.Errorf("Invalid amfId: %s,"+
					" should be 3 bytes hex string, range: 000000~FFFFFF", amfId)
				errs = append(errs, err)
			}
		}
		if len(errs) > 0 {
			return false, error(errs)
		}
	}

	if c.SupportTAIList != nil {
		var errs govalidator.Errors
		for _, v := range c.SupportTAIList {
			if v.PlmnId == nil {
				return false, fmt.Errorf("SupportTAIList: PlmnId is nil")
			}
			mcc := v.PlmnId.Mcc
			if result := govalidator.StringMatches(mcc, "^[0-9]{3}$"); !result {
				err := fmt.Errorf("Invalid mcc: %s, should be a 3-digit number", mcc)
				errs = append(errs, err)
			}

			mnc := v.PlmnId.Mnc
			if result := govalidator.StringMatches(mnc, "^[0-9]{2,3}$"); !result {
				err := fmt.Errorf("Invalid mnc: %s, should be a 2 or 3-digit number", mnc)
				errs = append(errs, err)
			}

			tac := v.Tac
			if result := govalidator.StringMatches(tac, "^[A-Fa-f0-9]{6}$"); !result {
				err := fmt.Errorf("Invalid tac: %s, should be 3 bytes hex string, range: 000000~FFFFFF", tac)
				errs = append(errs, err)
			}
		}
		if len(errs) > 0 {
			return false, error(errs)
		}
	}

	if c.PlmnSupportList != nil {
		var errs govalidator.Errors
		for _, v := range c.PlmnSupportList {
			if _, err := v.validate(); err != nil {
				errs = append(errs, err)
			}
		}
		if len(errs) > 0 {
			return false, error(errs)
		}
	}

	if c.SupportLadnList != nil {
		var errs govalidator.Errors
		for _, v := range c.SupportLadnList {
			if _, err := v.validate(); err != nil {
				errs = append(errs, err)
			}
		}
		if len(errs) > 0 {
			return false, error(errs)
		}
	}

	if c.Security != nil {
		if _, err := c.Security.validate(); err != nil {
			return false, err
		}
	}

	if n3gppVal := &(c.Non3gppDeregTimerValue); n3gppVal == nil {
		err := fmt.Errorf("invalid Non3gppDeregTimerValue: value is required")
		return false, err
	}

	if _, err := c.NetworkName.validate(); err != nil {
		return false, err
	}

	if c.NgapIE != nil {
		if _, err := c.NgapIE.validate(); err != nil {
			return false, err
		}
	}

	if c.NasIE != nil {
		if _, err := c.NasIE.validate(); err != nil {
			return false, err
		}
	}

	if _, err := c.T3513.validate(); err != nil {
		return false, err
	}

	if _, err := c.T3522.validate(); err != nil {
		return false, err
	}

	if _, err := c.T3550.validate(); err != nil {
		return false, err
	}

	if _, err := c.T3560.validate(); err != nil {
		return false, err
	}

	if _, err := c.T3565.validate(); err != nil {
		return false, err
	}

	if _, err := c.T3570.validate(); err != nil {
		return false, err
	}

	if _, err := c.T3555.validate(); err != nil {
		return false, err
	}

	if c.SCTP != nil {
		if _, err := c.SCTP.validate(); err != nil {
			return false, err
		}
	}

	if _, err := govalidator.ValidateStruct(c); err != nil {
		return false, appendInvalid(err)
	}

	return true, nil
}

// #WNC STMSI-FALLBACK/CONFIG
// Values allowed in nasIdentityFallbackIfNgapSTmsiMissing. Each one names a NAS message that
// arrives in an InitialUEMessage and carries NAS IE "5GS mobile identity".
const (
	// Service Request
	NasIdFallbackServiceRequest = "serviceRequest"
	// Registration Request, 5GS registration type 0x02
	NasIdFallbackMobilityRegistrationUpdating = "mobilityRegistrationUpdating"
	// Registration Request, 5GS registration type 0x03
	NasIdFallbackPeriodicRegistrationUpdating = "periodicRegistrationUpdating"
	// Registration Request, 5GS registration type 0x04
	NasIdFallbackEmergencyRegistration = "emergencyRegistration"
	// Deregistration Request (UE originating deregistration)
	NasIdFallbackDeregistrationRequest = "deregistrationRequest"
)

// #WNC STMSI-FALLBACK/CONFIG
func isNasIdFallbackName(name string) bool {
	switch name {
	case NasIdFallbackServiceRequest, NasIdFallbackMobilityRegistrationUpdating,
		NasIdFallbackPeriodicRegistrationUpdating, NasIdFallbackEmergencyRegistration,
		NasIdFallbackDeregistrationRequest:
		return true
	}
	return false
}

// #WNC STMSI-FALLBACK/CONFIG
// IsNasIdentityFallbackEnabled reports whether nasIdentityFallbackIfNgapSTmsiMissing lists name.
func (c *Configuration) IsNasIdentityFallbackEnabled(name string) bool {
	return slices.Contains(c.NasIdentityFallbackIfNgapSTmsiMissing, name)
}

type Sbi struct {
	Scheme       string `yaml:"scheme" valid:"required,scheme"`
	RegisterIPv4 string `yaml:"registerIPv4,omitempty" valid:"required,host"` // IP that is registered at NRF.
	BindingIPv4  string `yaml:"bindingIPv4,omitempty" valid:"required,host"`  // IP used to run the server in the node.
	Port         int    `yaml:"port,omitempty" valid:"required,port"`
	Tls          *Tls   `yaml:"tls,omitempty" valid:"optional"`
}

func (s *Sbi) validate() (bool, error) {
	govalidator.TagMap["scheme"] = govalidator.Validator(func(str string) bool {
		return str == "https" || str == "http"
	})

	if tls := s.Tls; tls != nil {
		if result, err := tls.validate(); err != nil {
			return result, err
		}
	}

	if _, err := govalidator.ValidateStruct(s); err != nil {
		return false, appendInvalid(err)
	}

	return true, nil
}

type Tls struct {
	Pem string `yaml:"pem,omitempty" valid:"type(string),minstringlength(1),required"`
	Key string `yaml:"key,omitempty" valid:"type(string),minstringlength(1),required"`
}

func (t *Tls) validate() (bool, error) {
	result, err := govalidator.ValidateStruct(t)
	return result, err
}

type Security struct {
	IntegrityOrder []string `yaml:"integrityOrder,omitempty" valid:"-"`
	CipheringOrder []string `yaml:"cipheringOrder,omitempty" valid:"-"`
}

func (s *Security) validate() (bool, error) {
	var errs govalidator.Errors

	if s.IntegrityOrder != nil {
		for _, val := range s.IntegrityOrder {
			if result := govalidator.Contains(val, "NIA"); !result {
				err := fmt.Errorf("Invalid integrityOrder: %s, should be NIA-series integrity algorithms", val)
				errs = append(errs, err)
			}
		}
	}
	if s.CipheringOrder != nil {
		for _, val := range s.CipheringOrder {
			if result := govalidator.Contains(val, "NEA"); !result {
				err := fmt.Errorf("Invalid cipheringOrder: %s, should be NEA-series ciphering algorithms", val)
				errs = append(errs, err)
			}
		}
	}

	if len(errs) > 0 {
		return false, error(errs)
	}

	return true, nil
}

type PlmnSupportItem struct {
	PlmnId     *models.PlmnId  `yaml:"plmnId" valid:"required"`
	SNssaiList []models.Snssai `yaml:"snssaiList,omitempty" valid:"required"`
}

func (p *PlmnSupportItem) validate() (bool, error) {
	var errs govalidator.Errors

	if _, err := govalidator.ValidateStruct(p); err != nil {
		return false, appendInvalid(err)
	}

	mcc := p.PlmnId.Mcc
	if result := govalidator.StringMatches(mcc, "^[0-9]{3}$"); !result {
		err := fmt.Errorf("Invalid mcc: %s, should be a 3-digit number", mcc)
		errs = append(errs, err)
	}

	mnc := p.PlmnId.Mnc
	if result := govalidator.StringMatches(mnc, "^[0-9]{2,3}$"); !result {
		err := fmt.Errorf("invalid mnc: %s, should be a 2 or 3-digit number", mnc)
		errs = append(errs, err)
	}

	for _, snssai := range p.SNssaiList {
		sst := snssai.Sst
		sd := snssai.Sd
		if result := govalidator.InRangeInt(sst, 0, 255); !result {
			err := fmt.Errorf("invalid sst: %d, should be in the range of 0~255", sst)
			errs = append(errs, err)
		}
		if sd != "" {
			if result := govalidator.StringMatches(sd, "^[A-Fa-f0-9]{6}$"); !result {
				err := fmt.Errorf("invalid sd: %s, should be 3 bytes hex string, range: 000000~FFFFFF", sd)
				errs = append(errs, err)
			}
		}
	}

	if len(errs) > 0 {
		return false, error(errs)
	}

	return true, nil
}

type Ladn struct {
	Dnn     string       `yaml:"dnn" valid:"type(string),minstringlength(1),required"`
	TaiList []models.Tai `yaml:"taiList" valid:"required"`
}

func (l *Ladn) validate() (bool, error) {
	if _, err := govalidator.ValidateStruct(l); err != nil {
		return false, appendInvalid(err)
	}

	var errs govalidator.Errors
	for _, v := range l.TaiList {
		if v.PlmnId == nil {
			return false, fmt.Errorf("PlmnId is nil")
		}
		mcc := v.PlmnId.Mcc
		if result := govalidator.StringMatches(mcc, "^[0-9]{3}$"); !result {
			err := fmt.Errorf("Invalid mcc: %s, should be a 3-digit number", mcc)
			errs = append(errs, err)
		}

		mnc := v.PlmnId.Mnc
		if result := govalidator.StringMatches(mnc, "^[0-9]{2,3}$"); !result {
			err := fmt.Errorf("Invalid mnc: %s, should be a 2 or 3-digit number", mnc)
			errs = append(errs, err)
		}

		tac := v.Tac
		if result := govalidator.StringMatches(tac, "^[A-Fa-f0-9]{6}$"); !result {
			err := fmt.Errorf("Invalid tac: %s, should be 3 bytes hex string, range: 000000~FFFFFF", tac)
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return false, error(errs)
	}

	return true, nil
}

type NetworkName struct {
	Full  string `yaml:"full" valid:"type(string)"`
	Short string `yaml:"short,omitempty" valid:"type(string)"`
}

func (n *NetworkName) validate() (bool, error) {
	if _, err := govalidator.ValidateStruct(n); err != nil {
		return false, appendInvalid(err)
	}

	return true, nil
}

type NgapIE struct {
	MobilityRestrictionList  *MobilityRestrictionList  `yaml:"mobilityRestrictionList,omitempty" valid:"optional"`
	MaskedIMEISV             *MaskedIMEISV             `yaml:"maskedIMEISV,omitempty" valid:"optional"`
	RedirectionVoiceFallback *RedirectionVoiceFallback `yaml:"redirectionVoiceFallback,omitempty" valid:"optional"`
}

func (n *NgapIE) validate() (bool, error) {
	if n.MobilityRestrictionList != nil {
		if _, err := n.MobilityRestrictionList.validate(); err != nil {
			return false, err
		}
	}

	if n.MaskedIMEISV != nil {
		if _, err := n.MaskedIMEISV.validate(); err != nil {
			return false, err
		}
	}

	if n.RedirectionVoiceFallback != nil {
		if _, err := n.RedirectionVoiceFallback.validate(); err != nil {
			return false, err
		}
	}

	if _, err := govalidator.ValidateStruct(n); err != nil {
		return false, appendInvalid(err)
	}

	return true, nil
}

type MobilityRestrictionList struct {
	Enable bool `yaml:"enable" valid:"type(bool)"`
}

func (m *MobilityRestrictionList) validate() (bool, error) {
	if _, err := govalidator.ValidateStruct(m); err != nil {
		return false, appendInvalid(err)
	}

	return true, nil
}

type MaskedIMEISV struct {
	Enable bool `yaml:"enable" valid:"type(bool)"`
}

func (m *MaskedIMEISV) validate() (bool, error) {
	if _, err := govalidator.ValidateStruct(m); err != nil {
		return false, appendInvalid(err)
	}

	return true, nil
}

type RedirectionVoiceFallback struct {
	Enable bool `yaml:"enable" valid:"type(bool)"`
}

func (r *RedirectionVoiceFallback) validate() (bool, error) {
	if _, err := govalidator.ValidateStruct(r); err != nil {
		return false, appendInvalid(err)
	}

	return true, nil
}

type Sctp struct {
	NumOstreams    uint `yaml:"numOstreams,omitempty" valid:"int"`
	MaxInstreams   uint `yaml:"maxInstreams,omitempty" valid:"int"`
	MaxAttempts    uint `yaml:"maxAttempts,omitempty" valid:"int"`
	MaxInitTimeout uint `yaml:"maxInitTimeout,omitempty" valid:"int"`
}

func (n *Sctp) validate() (bool, error) {
	var errs govalidator.Errors
	if _, err := govalidator.ValidateStruct(n); err != nil {
		return false, appendInvalid(err)
	}
	if n.NumOstreams > 10 || n.NumOstreams <= 0 {
		errs = append(errs, fmt.Errorf("0 < configuration.sctp.maxOsStream <=20"))
	}
	if n.MaxInstreams > 10 || n.MaxInstreams <= 0 {
		errs = append(errs, fmt.Errorf("0 < configuration.sctp.maxInputStream <=20"))
	}
	if n.MaxInitTimeout > 5 || n.MaxInitTimeout <= 0 {
		errs = append(errs, fmt.Errorf(" 0 < configuration.sctp.maxInitTimeOut<=5 "))
	}
	if n.MaxAttempts > 5 || n.MaxAttempts <= 0 {
		errs = append(errs, fmt.Errorf(" 0 < configuration.sctp.maxAttempts <=5 "))
	}
	if len(errs) > 0 {
		return false, errs
	}
	return true, nil
}

type NasIE struct {
	NetworkFeatureSupport5GS *NetworkFeatureSupport5GS `yaml:"networkFeatureSupport5GS,omitempty" valid:"optional"`
}

func (n *NasIE) validate() (bool, error) {
	if n.NetworkFeatureSupport5GS != nil {
		if _, err := n.NetworkFeatureSupport5GS.validate(); err != nil {
			return false, err
		}
	}

	if _, err := govalidator.ValidateStruct(n); err != nil {
		return false, appendInvalid(err)
	}

	return true, nil
}

type NetworkFeatureSupport5GS struct {
	Enable  bool  `yaml:"enable" valid:"type(bool)"`
	Length  uint8 `yaml:"length" valid:"type(uint8)"`
	ImsVoPS uint8 `yaml:"imsVoPS" valid:"type(uint8)"`
	Emc     uint8 `yaml:"emc" valid:"type(uint8)"`
	Emf     uint8 `yaml:"emf" valid:"type(uint8)"`
	IwkN26  uint8 `yaml:"iwkN26" valid:"type(uint8)"`
	Mpsi    uint8 `yaml:"mpsi" valid:"type(uint8)"`
	EmcN3   uint8 `yaml:"emcN3" valid:"type(uint8)"`
	Mcsi    uint8 `yaml:"mcsi" valid:"type(uint8)"`
}

func (f *NetworkFeatureSupport5GS) validate() (bool, error) {
	var errs govalidator.Errors

	if result := govalidator.InRangeInt(f.Length, 1, 3); !result {
		err := fmt.Errorf("Invalid length: %d, should be in the range of 1~3", f.Length)
		errs = append(errs, err)
	}
	if result := govalidator.InRangeInt(f.ImsVoPS, 0, 1); !result {
		err := fmt.Errorf("Invalid imsVoPS: %d, should be in the range of 0~1", f.ImsVoPS)
		errs = append(errs, err)
	}
	if result := govalidator.InRangeInt(f.Emc, 0, 3); !result {
		err := fmt.Errorf("Invalid emc: %d, should be in the range of 0~3", f.Emc)
		errs = append(errs, err)
	}
	if result := govalidator.InRangeInt(f.Emf, 0, 3); !result {
		err := fmt.Errorf("Invalid emf: %d, should be in the range of 0~3", f.Emf)
		errs = append(errs, err)
	}
	if result := govalidator.InRangeInt(f.IwkN26, 0, 1); !result {
		err := fmt.Errorf("Invalid iwkN26: %d, should be in the range of 0~1", f.IwkN26)
		errs = append(errs, err)
	}
	if result := govalidator.InRangeInt(f.Mpsi, 0, 1); !result {
		err := fmt.Errorf("Invalid mpsi: %d, should be in the range of 0~1", f.Mpsi)
		errs = append(errs, err)
	}
	if result := govalidator.InRangeInt(f.EmcN3, 0, 1); !result {
		err := fmt.Errorf("Invalid emcN3: %d, should be in the range of 0~1", f.EmcN3)
		errs = append(errs, err)
	}
	if result := govalidator.InRangeInt(f.Mcsi, 0, 1); !result {
		err := fmt.Errorf("Invalid mcsi: %d, should be in the range of 0~1", f.Mcsi)
		errs = append(errs, err)
	}
	if _, err := govalidator.ValidateStruct(f); err != nil {
		return false, appendInvalid(err)
	}

	if len(errs) > 0 {
		return false, error(errs)
	}

	return true, nil
}

type TimerValue struct {
	Enable        bool          `yaml:"enable" valid:"type(bool)"`
	ExpireTime    time.Duration `yaml:"expireTime" valid:"type(time.Duration)"`
	MaxRetryTimes int           `yaml:"maxRetryTimes,omitempty" valid:"type(int)"`
}

func (t *TimerValue) validate() (bool, error) {
	if _, err := govalidator.ValidateStruct(t); err != nil {
		return false, appendInvalid(err)
	}

	return true, nil
}

func appendInvalid(err error) error {
	var errs govalidator.Errors

	if err == nil {
		return nil
	}

	es := err.(govalidator.Errors).Errors()
	for _, e := range es {
		errs = append(errs, fmt.Errorf("Invalid %w", e))
	}

	return error(errs)
}

func (c *Config) Print() {
	spew.Config.Indent = "\t"
	str := spew.Sdump(c.Configuration)
	logger.CfgLog.Infof("==================================================")
	logger.CfgLog.Infof("%s", str)
	logger.CfgLog.Infof("==================================================")
}

func (c *Config) GetVersion() string {
	c.RLock()
	defer c.RUnlock()

	if c.Info.Version != "" {
		return c.Info.Version
	}
	return ""
}

func (c *Config) SetLogEnable(enable bool) {
	c.Lock()
	defer c.Unlock()

	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		c.Logger = &Logger{
			Enable: enable,
			Level:  "info",
		}
	} else {
		c.Logger.Enable = enable
	}
}

func (c *Config) SetLogLevel(level string) {
	c.Lock()
	defer c.Unlock()

	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		c.Logger = &Logger{
			Level: level,
		}
	} else {
		c.Logger.Level = level
	}
}

func (c *Config) SetLogReportCaller(reportCaller bool) {
	c.Lock()
	defer c.Unlock()

	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		c.Logger = &Logger{
			Level:        "info",
			ReportCaller: reportCaller,
		}
	} else {
		c.Logger.ReportCaller = reportCaller
	}
}

func (c *Config) GetLogEnable() bool {
	c.RLock()
	defer c.RUnlock()
	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		return false
	}
	return c.Logger.Enable
}

func (c *Config) GetLogLevel() string {
	c.RLock()
	defer c.RUnlock()
	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		return "info"
	}
	return c.Logger.Level
}

func (c *Config) GetLogReportCaller() bool {
	c.RLock()
	defer c.RUnlock()
	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		return false
	}
	return c.Logger.ReportCaller
}

func (c *Config) GetSbiScheme() string {
	if c.Configuration != nil && c.Configuration.Sbi != nil && c.Configuration.Sbi.Scheme != "" {
		return c.Configuration.Sbi.Scheme
	}
	return AmfSbiDefaultScheme
}

func (c *Config) GetSbiPort() int {
	if c.Configuration != nil && c.Configuration.Sbi != nil && c.Configuration.Sbi.Port != 0 {
		return c.Configuration.Sbi.Port
	}
	return AmfSbiDefaultPort
}

func (c *Config) GetSbiBindingIP() string {
	bindIP := "0.0.0.0"
	if c.Configuration == nil || c.Configuration.Sbi == nil {
		return bindIP
	}
	if c.Configuration.Sbi.BindingIPv4 != "" {
		if bindIP = os.Getenv(c.Configuration.Sbi.BindingIPv4); bindIP != "" {
			logger.CfgLog.Infof("Parsing ServerIPv4 [%s] from ENV Variable", bindIP)
		} else {
			bindIP = c.Configuration.Sbi.BindingIPv4
		}
	}
	return bindIP
}

func (c *Config) GetSbiBindingAddr() string {
	return c.GetSbiBindingIP() + ":" + strconv.Itoa(c.GetSbiPort())
}

func (c *Config) GetSbiRegisterIP() string {
	if c.Configuration != nil && c.Configuration.Sbi != nil && c.Configuration.Sbi.RegisterIPv4 != "" {
		return c.Configuration.Sbi.RegisterIPv4
	}
	return AmfSbiDefaultIPv4
}

func (c *Config) GetSbiRegisterAddr() string {
	return c.GetSbiRegisterIP() + ":" + strconv.Itoa(c.GetSbiPort())
}

func (c *Config) GetSbiUri() string {
	return c.GetSbiScheme() + "://" + c.GetSbiRegisterAddr()
}

func (c *Config) GetNrfUri() string {
	if c.Configuration != nil && c.Configuration.NrfUri != "" {
		return c.Configuration.NrfUri
	}
	return AmfDefaultNrfUri
}

func (c *Config) GetServiceNameList() []string {
	if c.Configuration != nil && len(c.Configuration.ServiceNameList) > 0 {
		return c.Configuration.ServiceNameList
	}
	return nil
}

func (c *Config) GetNgapIEMobilityRestrictionList() *MobilityRestrictionList {
	if c != nil && c.Configuration != nil && c.Configuration.NgapIE != nil {
		return c.Configuration.NgapIE.MobilityRestrictionList
	}
	return nil
}

func (c *Config) GetNgapIEMaskedIMEISV() *MaskedIMEISV {
	if c.Configuration != nil && c.Configuration.NgapIE != nil {
		return c.Configuration.NgapIE.MaskedIMEISV
	}
	return nil
}

func (c *Config) GetNgapIERedirectionVoiceFallback() *RedirectionVoiceFallback {
	if c.Configuration != nil && c.Configuration.NgapIE != nil {
		return c.Configuration.NgapIE.RedirectionVoiceFallback
	}
	return nil
}

func (c *Config) GetNasIENetworkFeatureSupport5GS() *NetworkFeatureSupport5GS {
	if c.Configuration != nil && c.Configuration.NasIE != nil {
		return c.Configuration.NasIE.NetworkFeatureSupport5GS
	}
	return nil
}

func (c *Config) GetNgapPort() int {
	if c.Configuration.NgapPort != 0 {
		return c.Configuration.NgapPort
	}
	return ngapDefaultPort
}

func (c *Config) GetSctpConfig() *Sctp {
	if c.Configuration != nil && c.Configuration.SCTP != nil {
		return c.Configuration.SCTP
	}
	return &Sctp{
		NumOstreams:    sctpDefaultNumOstreams,
		MaxInstreams:   sctpDefaultMaxInstreams,
		MaxAttempts:    sctpDefaultMaxAttempts,
		MaxInitTimeout: sctpDefaultMaxInitTimeout,
	}
}

func (c *Config) GetCertPemPath() string {
	c.RLock()
	defer c.RUnlock()
	return c.Configuration.Sbi.Tls.Pem
}

func (c *Config) GetCertKeyPath() string {
	c.RLock()
	defer c.RUnlock()
	return c.Configuration.Sbi.Tls.Key
}
