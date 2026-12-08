package repo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/chia-network/repo-content-updater/internal/config"
)

func renderedTemplateJobs(t *testing.T, name string) *yaml.Node {
	t.Helper()
	root := filepath.Join("..", "..")
	cfg, err := config.LoadConfig(filepath.Join(root, "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(root, "templates", name))
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := ProcessTemplate(raw, cfg.Variables, nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(rendered, &doc); err != nil {
		t.Fatal(err)
	}
	jobs := mappingValue(documentRoot(&doc), "jobs")
	if jobs == nil {
		t.Fatalf("%s has no jobs mapping", name)
	}
	return jobs
}

func jobIf(t *testing.T, jobs *yaml.Node, job string) *yaml.Node {
	t.Helper()
	node := mappingValue(mappingValue(jobs, job), "if")
	if node == nil || node.Kind != yaml.ScalarNode {
		t.Fatalf("%s job has no if scalar", job)
	}
	return node
}

func TestDependencyReviewSkipsPrivateRepositories(t *testing.T) {
	jobs := renderedTemplateJobs(t, "dependency-review.yml")

	dependencyReview := jobIf(t, jobs, "dependency-review")
	if !strings.Contains(dependencyReview.Value, "!github.event.repository.private") {
		t.Errorf("dependency-review if = %q, want it to skip private repositories", dependencyReview.Value)
	}
	if !strings.Contains(dependencyReview.Value, "github.repository_owner == 'Chia-Network'") {
		t.Errorf("dependency-review if = %q, want the Chia-Network owner check", dependencyReview.Value)
	}
	if !strings.Contains(dependencyReview.Value, "!endsWith(github.event.repository.name, '-private')") {
		t.Errorf("dependency-review if = %q, want it to skip repos whose name ends in -private", dependencyReview.Value)
	}
	assertUnquotedScalar(t, "dependency-review", dependencyReview)

	osvScanner := jobIf(t, jobs, "osv-scanner")
	wantOSV := "github.repository_owner == 'Chia-Network' && !endsWith(github.event.repository.name, '-private')"
	if osvScanner.Value != wantOSV {
		t.Errorf("osv-scanner if = %q, want %q", osvScanner.Value, wantOSV)
	}
	assertUnquotedScalar(t, "osv-scanner", osvScanner)
}

func TestArtifactReviewSkipsPrivateRepositories(t *testing.T) {
	jobs := renderedTemplateJobs(t, "dependency-artifact-review.yml")

	review := jobIf(t, jobs, "review")
	wantReview := "github.repository_owner == 'Chia-Network' && (github.event_name == 'workflow_dispatch' || (github.event_name == 'pull_request' && github.event.pull_request.user.login == 'dependabot[bot]')) && !endsWith(github.event.repository.name, '-private')"
	if review.Value != wantReview {
		t.Errorf("review if = %q, want %q", review.Value, wantReview)
	}
	assertUnquotedScalar(t, "review", review)

	downstream := mappingValue(jobs, "dependency-artifact-review")
	if downstream == nil {
		t.Fatal("no dependency-artifact-review job")
	}
	needs := mappingValue(downstream, "needs")
	if needs == nil {
		t.Fatal("dependency-artifact-review job has no needs")
	}
	if needs.Value != "review" {
		t.Errorf("dependency-artifact-review needs = %q, want %q", needs.Value, "review")
	}
	downstreamIf := jobIf(t, jobs, "dependency-artifact-review")
	wantDownstream := "${{ always() && !cancelled() && needs.review.result != 'skipped' }}"
	if downstreamIf.Value != wantDownstream {
		t.Errorf("dependency-artifact-review if = %q, want %q", downstreamIf.Value, wantDownstream)
	}
}

func assertUnquotedScalar(t *testing.T, name string, node *yaml.Node) {
	t.Helper()
	if node.Style&yaml.DoubleQuotedStyle != 0 || node.Style&yaml.SingleQuotedStyle != 0 {
		t.Errorf("%s if is quoted in YAML: %q", name, node.Value)
	}
}
