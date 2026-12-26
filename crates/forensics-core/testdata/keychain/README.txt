test.keychain-db: made on macOS with
  security create-keychain -p tr0ub4dor-test test.keychain-db
  security add-generic-password -a Chrome -s "Chrome Safe Storage" -w dGVzdC1jaHJvbWUta2V5LTEyMw== test.keychain-db
  security add-generic-password -a Brave -s "Brave Safe Storage" -w brave-secret-key test.keychain-db
  security add-internet-password -a jean@example.org -s www.example.org -r htps -p /login -w "p@ss wörd" test.keychain-db
Invented data only; the password is tr0ub4dor-test.
