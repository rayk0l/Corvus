package core

// ProcessLinkage describes whether two findings can be attributed to the same
// process instance. It is separate from evidence class and assessment.
type ProcessLinkage string

const (
	ProcessLinked               ProcessLinkage = "LINKED"
	ProcessNotLinked            ProcessLinkage = "NOT_LINKED"
	ProcessLinkageIndeterminate ProcessLinkage = "INDETERMINATE"
)

// ProcessLinkageBetween compares only trustworthy process-instance and source
// observation metadata. Names and paths alone never establish linkage.
func ProcessLinkageBetween(a, b Finding) ProcessLinkage {
	if a.ProcessID == nil || b.ProcessID == nil {
		return ProcessLinkageIndeterminate
	}
	if *a.ProcessID != *b.ProcessID {
		return ProcessNotLinked
	}
	if a.ProcessStartTime == nil || b.ProcessStartTime == nil || a.ObservedAt == nil || b.ObservedAt == nil {
		return ProcessLinkageIndeterminate
	}
	if !a.ProcessStartTime.Equal(*b.ProcessStartTime) {
		return ProcessNotLinked
	}
	if a.ProcessStartTime.After(*a.ObservedAt) || b.ProcessStartTime.After(*b.ObservedAt) {
		return ProcessNotLinked
	}
	return ProcessLinked
}

// FindingsKnownDependent identifies evidence derived from the same raw
// observation. Shared process identity establishes linkage, not dependence.
// False does not prove independence.
func FindingsKnownDependent(a, b Finding) bool {
	return a.RawObservationID != "" && a.RawObservationID == b.RawObservationID
}
