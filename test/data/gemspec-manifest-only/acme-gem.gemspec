# frozen_string_literal: true

Gem::Specification.new do |s|
  s.name = "acme-gem"
  s.version = "0.9.5"
  s.summary = "Manifest-only ruby fixture: a gemspec with no Gemfile.lock and no install, scanned with --no-install-deps."
  s.authors = ["Acme Team"]
  s.license = "Apache-2.0"
  s.required_ruby_version = ">= 3.0"
  s.add_runtime_dependency "rack", "~> 3.0"
  s.add_runtime_dependency "puma", ">= 5.0", "< 7.0"
  s.add_development_dependency "rspec", "~> 3.12"
end
