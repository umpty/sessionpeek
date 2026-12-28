set -e
gem install --no-document rails 2>&1 | tail -2
ruby /gen/rails.rb /out
LEGACY=1 ruby /gen/rails.rb /out legacy
