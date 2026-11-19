package context

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/openapi/models"
)

// #WNC GUTI-PLMN
// newGutiPlmnTestContext returns an AMF that serves 466-11 as ServedGuamiList[0] and 310-260 as a
// later entry, like config/amfcfg.yaml.
func newGutiPlmnTestContext() *AMFContext {
	return &AMFContext{ServedGuamiList: []models.Guami{
		{PlmnId: &models.PlmnIdNid{Mcc: "466", Mnc: "11"}, AmfId: "cafe00"},
		{PlmnId: &models.PlmnIdNid{Mcc: "310", Mnc: "260"}, AmfId: "cafe03"},
	}}
}

// #WNC GUTI-PLMN
// newGutiPlmnTestUe returns a UE whose TAI PLMN is taiPlmn (nil = TAI not known yet).
func newGutiPlmnTestUe(guti string, plmnId models.PlmnId, taiPlmn *models.PlmnId) *AmfUe {
	return &AmfUe{
		Guti:   guti,
		Tmsi:   1,
		PlmnId: plmnId,
		Tai:    models.Tai{PlmnId: taiPlmn, Tac: "000001"},
		GmmLog: logger.GmmLog,
	}
}

// #WNC GUTI-PLMN/REALLOCATE
func TestAlignGutiWithServingPlmn(t *testing.T) {
	plmn310260 := &models.PlmnId{Mcc: "310", Mnc: "260"}
	tests := []struct {
		name       string
		guti       string
		taiPlmn    *models.PlmnId
		wantPrefix string
		wantSame   bool
	}{
		{
			name:       "placeholder GUTI of ServedGuamiList[0] on a 310-260 cell: reallocated",
			guti:       "46611cafe0000000001",
			taiPlmn:    plmn310260,
			wantPrefix: "310260cafe03",
		},
		{
			name:     "GUTI already from the 310-260 GUAMI: kept",
			guti:     "310260cafe0300000005",
			taiPlmn:  plmn310260,
			wantSame: true,
		},
		{
			name:     "TAI not known yet: kept",
			guti:     "46611cafe0000000001",
			wantSame: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ue := newGutiPlmnTestUe(tt.guti, models.PlmnId{}, tt.taiPlmn)
			newGutiPlmnTestContext().AlignGutiWithServingPlmn(ue)
			if tt.wantSame {
				require.Equal(t, tt.guti, ue.Guti)
				return
			}
			require.True(t, strings.HasPrefix(ue.Guti, tt.wantPrefix), ue.Guti)
			require.Len(t, ue.Guti, len(tt.wantPrefix)+8)
		})
	}
}

// #WNC GUTI-PLMN/SERVING-PLMN
func TestSetServingPlmn(t *testing.T) {
	plmn310260 := models.PlmnId{Mcc: "310", Mnc: "260"}
	plmn46611 := models.PlmnId{Mcc: "466", Mnc: "11"}
	tests := []struct {
		name    string
		plmnId  models.PlmnId
		taiPlmn *models.PlmnId
		want    models.PlmnId
	}{
		{
			name:    "ue.PlmnId taken from an old 466-11 GUTI on a 310-260 cell: set to 310-260",
			plmnId:  plmn46611,
			taiPlmn: &plmn310260,
			want:    plmn310260,
		},
		{
			name:    "ue.PlmnId already 310-260: kept",
			plmnId:  plmn310260,
			taiPlmn: &plmn310260,
			want:    plmn310260,
		},
		{
			name:   "TAI not known yet: kept",
			plmnId: plmn46611,
			want:   plmn46611,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ue := newGutiPlmnTestUe("", tt.plmnId, tt.taiPlmn)
			newGutiPlmnTestContext().SetServingPlmn(ue)
			require.Equal(t, tt.want, ue.PlmnId)
		})
	}
}
