package context

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
)

// #WNC UECM-GUAMI/DEREGISTRATION
func TestUeCmDeregistrationGuami(t *testing.T) {
	amfSelf := newGutiPlmnTestContext()
	guami46611 := amfSelf.ServedGuamiList[0]
	guami310260 := amfSelf.ServedGuamiList[1]
	plmn46611 := models.PlmnId{Mcc: "466", Mnc: "11"}
	plmn310260 := models.PlmnId{Mcc: "310", Mnc: "260"}

	tests := []struct {
		name   string
		stored *models.Guami
		plmnId models.PlmnId
		want   models.Guami
	}{
		{
			// The registration GUAMI wins even after ue.PlmnId changed.
			name:   "registration GUAMI stored: sent unchanged",
			stored: &guami310260,
			plmnId: plmn46611,
			want:   guami310260,
		},
		{
			name:   "nothing stored: served GUAMI of ue.PlmnId",
			plmnId: plmn310260,
			want:   guami310260,
		},
		{
			name:   "nothing stored, ue.PlmnId 466-11: ServedGuamiList[0]",
			plmnId: plmn46611,
			want:   guami46611,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ue := newGutiPlmnTestUe("", tt.plmnId, nil)
			ue.UeCmGuami = make(map[models.AccessType]models.Guami)
			if tt.stored != nil {
				ue.UeCmGuami[models.AccessType__3_GPP_ACCESS] = *tt.stored
			}
			got := amfSelf.UeCmDeregistrationGuami(ue, models.AccessType__3_GPP_ACCESS)
			require.Equal(t, tt.want.AmfId, got.AmfId)
			require.Equal(t, *tt.want.PlmnId, *got.PlmnId)
		})
	}
}
