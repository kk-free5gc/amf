package factory

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// #WNC STMSI-FALLBACK/CONFIG
func TestIsNasIdentityFallbackEnabled(t *testing.T) {
	c := &Configuration{
		NasIdentityFallbackIfNgapSTmsiMissing: []string{
			NasIdFallbackServiceRequest,
			NasIdFallbackMobilityRegistrationUpdating,
		},
	}
	require.True(t, c.IsNasIdentityFallbackEnabled(NasIdFallbackServiceRequest))
	require.True(t, c.IsNasIdentityFallbackEnabled(NasIdFallbackMobilityRegistrationUpdating))
	require.False(t, c.IsNasIdentityFallbackEnabled(NasIdFallbackPeriodicRegistrationUpdating))
	require.False(t, c.IsNasIdentityFallbackEnabled(NasIdFallbackEmergencyRegistration))

	absent := &Configuration{}
	require.False(t, absent.IsNasIdentityFallbackEnabled(NasIdFallbackServiceRequest))
}

// #WNC STMSI-FALLBACK/CONFIG
func TestIsNasIdFallbackName(t *testing.T) {
	for _, name := range []string{
		NasIdFallbackServiceRequest,
		NasIdFallbackMobilityRegistrationUpdating,
		NasIdFallbackPeriodicRegistrationUpdating,
		NasIdFallbackEmergencyRegistration,
		NasIdFallbackDeregistrationRequest,
	} {
		require.True(t, isNasIdFallbackName(name), name)
	}
	require.False(t, isNasIdFallbackName("mobilityRegistration"))
	require.False(t, isNasIdFallbackName("useNasIdentityIfNgapSTmsiMissing"))
}
