package engine

type Detector interface {
	Scan(path string) error
}
