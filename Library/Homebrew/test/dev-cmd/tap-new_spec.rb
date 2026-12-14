# typed: strict
# frozen_string_literal: true

require "cmd/shared_examples/args_parse"
require "dev-cmd/tap-new"
require "yaml"

RSpec.describe Homebrew::DevCmd::TapNew do
  it_behaves_like "parseable arguments"

  it "keeps the registry token with the selected formulae in a GitHub Packages tap" do
    tap = Tap.fetch("homebrew", "packages")
    described_class.new(["--no-git", tap.name]).run
    steps = YAML.load_file(tap.path/".github/workflows/tests.yml").fetch("jobs").fetch("test-bot").fetch("steps")

    expect(steps.filter_map { |step| step["run"] if step.dig("env", "HOMEBREW_DOCKER_REGISTRY_TOKEN") })
      .to contain_exactly(a_string_including("--only-formulae --root-url=", '--testing-formulae="$TESTING_FORMULAE"'))
  ensure
    FileUtils.rm_rf(tap.path) if tap
  end

  sig { params(path: Pathname, required: T::Array[String], forbidden: T::Array[String]).void }
  def expect_workflow(path, required:, forbidden:)
    workflow = path.read
    YAML.parse(workflow)
    expect(workflow).to include(*required)
    expect(workflow).not_to include(*forbidden)
  end

  it "leaves GitHub Packages and the attestation bundle out of a GitHub Releases tap" do
    tap = Tap.fetch("homebrew", "releases")
    described_class.new(["--no-git", "--github-releases", tap.name]).run

    expect((tap.path/".github/workflows").children.map(&:read).join)
      .not_to include("packages: write", "ATTESTATION_BUNDLE", "--attestation-bundle", "--root-url=", "TAP_NEW_")
  ensure
    FileUtils.rm_rf(tap.path) if tap
  end

  it "publishes each bottle's attestation with it by default" do
    tap = Tap.fetch("homebrew", "packages")
    described_class.new(["--no-git", tap.name]).run
    steps = YAML.load_file(tap.path/".github/workflows/publish.yml").fetch("jobs").fetch("pr-pull").fetch("steps")

    expect(steps.map { |step| [step["id"], step.dig("env", "ATTESTATION_BUNDLE"), step["run"]] }.last(3)).to eq([
      ["attest", nil, nil],
      [nil, "${{ steps.attest.outputs.bundle-path }}",
       'brew pr-upload --debug --attestation-bundle="$ATTESTATION_BUNDLE"'],
      [nil, nil, nil],
    ])
  ensure
    FileUtils.rm_rf(tap.path) if tap
  end

  test_each_hash({
    "requires attestations in a GitHub Packages tap" => [],
    "requires none in a GitHub Releases tap"         => ["--github-releases"],
  }) do |declaration, options|
    it declaration do
      tap = Tap.fetch("homebrew", "declares")
      described_class.new(["--no-git", *options, tap.name]).run

      expect((tap.path/Tap::HOMEBREW_TAP_ATTESTATIONS_FILE).exist?).to be(options.empty?)
    ensure
      FileUtils.rm_rf(tap.path) if tap
    end
  end

  it "initializes a new tap with a README file and GitHub Actions CI", :aggregate_failures, :integration_test do
    ENV.update("HOMEBREW_GIT_NAME" => "Homebrew Test", "HOMEBREW_GIT_EMAIL" => "test@example.com")

    expect { brew "tap-new", "--verbose", "homebrew/foo" }
      .to be_a_success
      .and output(%r{homebrew/foo}).to_stdout
      .and not_to_output.to_stderr

    tap = Tap.fetch("homebrew", "foo")
    expect((tap.path/"README.md").read).to include(
      "## How do I install packages?", "brew install homebrew/foo/<package>"
    )
    expect(Utils.safe_popen_read("git", "-C", tap.path, "log", "-1", "--format=%s"))
      .to eq("Create homebrew/foo tap\n")

    YAML.parse((tap.path/".github/dependabot.yml").read)
    expect_workflow(tap.path/".github/workflows/tests.yml", required: [
      "brew test-bot --only-packages-detect", "brew test-bot --only-casks",
      '--testing-formulae="$TESTING_FORMULAE"', '--testing-casks="$TESTING_CASKS"',
      '--added-casks="$ADDED_CASKS"', "options: --privileged"
    ], forbidden: ["HOMEBREW_DEVELOPER"])

    expect_workflow(tap.path/".github/workflows/publish.yml", required: [
      "workflow_dispatch:", "description: Expected pull request head commit SHA (optional)",
      "attestations: write", "id-token: write", "id: pull_bottles",
      'brew pr-pull --debug --no-upload --retain-bottle-dir --tap="$GITHUB_REPOSITORY" --head-sha="$HEAD_SHA"',
      'brew pr-pull --debug --no-upload --retain-bottle-dir --tap="$GITHUB_REPOSITORY" "$PULL_REQUEST"',
      "name: Generate build provenance",
      'subject-path: "${{ steps.pull_bottles.outputs.bottle_path }}/*.tar.gz"'
    ], forbidden: ["HOMEBREW_DEVELOPER", "pull_request_target", "workflow_run", "gh pr view"])

    expect_workflow(tap.path/".github/workflows/autobump.yml", required: [
      "- main", "runs-on: ubuntu-latest", 'brew bump --no-fork --open-pr --bump-synced --tap="$TAP_NAME"'
    ], forbidden: [
      "HOMEBREW_DEVELOPER", "pull_request_target", "workflow_run", "TAP_NEW_",
      'cron: "1 1 1 1 1"', "# this will be changed later and randomised by brew tap-new"
    ])
  end
end
