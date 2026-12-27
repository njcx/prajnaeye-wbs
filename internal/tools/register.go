package tools

// RegisterAll registers every tool group into a new registry.
func RegisterAll() (*Registry, error) {
	reg := NewRegistry()
	for _, fn := range []func(*Registry) error{
		RegisterRepositoryTools,
		RegisterSymbolTools,
		RegisterCallGraphTools,
		RegisterDataFlowTools,
		RegisterContextTools,
		RegisterValidationTools,
		RegisterReportTools,
	} {
		if err := fn(reg); err != nil {
			return nil, err
		}
	}
	return reg, nil
}
