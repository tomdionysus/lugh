//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <fstream>
#include <iterator>

#include "dannan/config/node_settings.h"
#include "dannan/supervise/node_program.h"
#include "lugh/node/config.h"
#include "lugh/test/fixtures/map_environment.h"
#include "lugh/test/fixtures/temp_directory.h"

using lugh::Config;
using lugh::ConfigLoader;
using lugh::Result;
using Purpose = lugh::ConfigLoader::Purpose;
using Arguments = std::vector<std::string>;

namespace {

// The settings are read by Dannan's reader, inside its node-program helper, whose layering, log,
// threads and command words are tested in Dannan; these say what Lugh's settings are and how Lugh
// checks them. The reader here is the helper's as Lugh's settings meet it: the cluster's, which
// carry the state directory, and Lugh's.
class Loader {
 public:
  explicit Loader(std::map<std::string, std::string> environment = {}, std::string default_path = "")
      : _environment(std::move(environment)), _default_path(std::move(default_path)) {}

  Result<Config> load(Arguments arguments, Purpose purpose = Purpose::serve) {
    dannan::config::Reader reader;
    // Exactly what the helper declares beside the program's own: the node's settings and its own.
    dannan::supervise::add_program_settings(reader, "LUGH");
    ConfigLoader::add_settings(reader);
    reader.config_variable = "LUGH_CONFIG";
    reader.default_path = _default_path;
    reader.environment = &_environment;
    try {
      const auto read = reader.read(arguments);
      _warnings = read.warnings;
      return ConfigLoader::read(read, purpose);
    } catch (const dannan::config::ConfigError& refused) {
      return Result<Config>::failure(refused.what());
    }
  }

  const std::vector<std::string>& warnings() const { return _warnings; }

 private:
  MapEnvironment _environment;
  std::string _default_path;
  std::vector<std::string> _warnings;
};

// Every serve needs the TLS pair, so the tests about other settings give it on the command
// line and are about what they are about.
Arguments with_tls(Arguments more = {}) {
  Arguments out{"--https-tls-certificate", "/etc/lugh/cert.pem", "--https-tls-key", "/etc/lugh/key.pem"};
  out.insert(out.end(), more.begin(), more.end());
  return out;
}

Arguments with_config(const std::string& path, Arguments more = {}) {
  more.insert(more.begin(), {"--config", path});
  return with_tls(more);
}

std::vector<std::string> networks(const Config& config) {
  std::vector<std::string> out;
  for (const auto& network : config.trusted_proxies) out.push_back(network.to_string());
  return out;
}

const std::string kTls = "https: { tls: { certificate: /c.pem, key: /k.pem } }\n";

}  // namespace

TEST(Config, DefaultsWithNoFileAnywhere) {
  const auto result = Loader().load(with_tls());
  ASSERT_TRUE(result.ok) << result.error;

  const auto& config = result.value;
  EXPECT_TRUE(config.path.empty());
  EXPECT_FALSE(config.passphrase);
  EXPECT_EQ(config.address, "0.0.0.0");
  EXPECT_EQ(config.port, 8443);
  EXPECT_EQ(config.state_directory, "/var/lib/lugh");
  EXPECT_EQ(config.breached_passwords, "");
  EXPECT_TRUE(config.trusted_proxies.empty());
}

TEST(Config, TheTlsPairIsRequiredToServe) {
  const auto result = Loader().load({});
  EXPECT_FALSE(result.ok);
  EXPECT_NE(result.error.find("tls.certificate"), std::string::npos);
  EXPECT_NE(result.error.find("no plaintext"), std::string::npos);
  EXPECT_FALSE(Loader().load({"--https-tls-certificate", "/c.pem"}).ok);
}

TEST(Config, InitNeedsNoTlsPair) {
  const auto result = Loader().load({"init"}, Purpose::init);
  ASSERT_TRUE(result.ok) << result.error;
  EXPECT_FALSE(result.value.passphrase);
}

TEST(Config, RecoverNeedsNoTlsPairAndTakesNoPassphraseFlag) {
  EXPECT_TRUE(Loader().load({"recover", "root"}, Purpose::recover).ok);
  EXPECT_FALSE(Loader().load({"recover", "root", "--passphrase"}, Purpose::recover).ok);
}

TEST(Config, PassphraseIsForInitOnly) {
  const auto serving = Loader().load(with_tls({"--passphrase"}));
  EXPECT_FALSE(serving.ok);
  EXPECT_EQ(serving.error, "--passphrase is for init");

  const auto init = Loader().load({"init", "--cluster-state=/srv/lugh", "--passphrase"}, Purpose::init);
  ASSERT_TRUE(init.ok) << init.error;
  EXPECT_TRUE(init.value.passphrase);
  EXPECT_EQ(init.value.state_directory, "/srv/lugh");
}

TEST(Config, TheMostHttpsConnections) {
  const auto by_default = Loader().load(with_tls({}));
  ASSERT_TRUE(by_default.ok) << by_default.error;
  EXPECT_EQ(by_default.value.https_most_connections, 1024u);

  TempDirectory dir;
  const auto with = [&](const std::string& most) {
    const auto path = dir.write("most-" + most + ".yaml", "https: { most_connections: " + most + " }\n");
    return Loader().load(with_tls({"--config", path.string()}));
  };
  EXPECT_EQ(with("4096").value.https_most_connections, 4096u);
  for (const auto* refused : {"0", "4097", "many"}) {
    const auto result = with(refused);
    EXPECT_FALSE(result.ok) << refused;
    EXPECT_NE(result.error.find("https.most_connections"), std::string::npos) << result.error;
  }
}

TEST(Config, TheMostHttpsHeaderBytes) {
  const auto by_default = Loader().load(with_tls({}));
  ASSERT_TRUE(by_default.ok) << by_default.error;
  EXPECT_EQ(by_default.value.https_most_header_bytes, 32u * 1024);

  TempDirectory dir;
  const auto with = [&](const std::string& most) {
    const auto path = dir.write("headers-" + most + ".yaml", "https: { most_header_bytes: " + most + " }\n");
    return Loader().load(with_tls({"--config", path.string()}));
  };
  for (const auto* taken : {"16384", "262144"}) EXPECT_EQ(std::to_string(with(taken).value.https_most_header_bytes), taken);
  for (const auto* refused : {"16383", "262145", "many"}) {
    const auto result = with(refused);
    EXPECT_FALSE(result.ok) << refused;
    EXPECT_NE(result.error.find("https.most_header_bytes is a number, 16384 to 262144"), std::string::npos) << result.error;
  }
}

TEST(Config, UnknownFlagsAndMissingValuesAreErrors) {
  const auto unknown = Loader().load(with_tls({"--prot", "80"}));
  EXPECT_FALSE(unknown.ok);
  EXPECT_NE(unknown.error.find("--prot"), std::string::npos);
  EXPECT_FALSE(Loader().load(with_tls({"--https-listen-port"})).ok);
}

TEST(Config, ReadsEverySettingFromTheFile) {
  TempDirectory dir;
  const auto path = dir.write("config.yaml",
                              "https: { listen: { address: 127.0.0.1, port: 8099 }, tls: { certificate: /srv/cert.pem, key: /srv/key.pem } }\n"
                              "proxy: { trusted_networks: [10.255.0.0/16] }\n"
                              "cluster: { state: /srv/lugh }\n"
                              "authn: { breached_passwords: /etc/lugh/breached.txt }\n");
  Loader load;
  const auto result = load.load({"--config", path.string()});
  ASSERT_TRUE(result.ok) << result.error;

  const auto& config = result.value;
  EXPECT_EQ(config.path, path.string());
  EXPECT_EQ(config.address, "127.0.0.1");
  EXPECT_EQ(config.port, 8099);
  EXPECT_EQ(config.tls_certificate, "/srv/cert.pem");
  EXPECT_EQ(config.tls_key, "/srv/key.pem");
  EXPECT_EQ(networks(config), (std::vector<std::string>{"10.255.0.0/16"}));
  EXPECT_EQ(config.state_directory, "/srv/lugh");
  EXPECT_EQ(config.breached_passwords, "/etc/lugh/breached.txt");
  EXPECT_TRUE(load.warnings().empty());
}

TEST(Config, TheLayersInOrder) {
  TempDirectory dir;
  const auto path = dir.write("config.yaml", "https: { listen: { port: 8099 }, tls: { certificate: /c.pem, key: /k.pem } }\ncluster: { state: /file/lugh }\n");
  dir.write("secrets.yaml", "https: { listen: { port: 8100 } }\n");

  EXPECT_EQ(Loader().load({"--config", path.string()}).value.port, 8100);

  const auto from_environment = Loader({{"LUGH_HTTPS_LISTEN_PORT", "8101"}, {"LUGH_HTTPS_TLS_KEY", "/env/key.pem"}, {"LUGH_CLUSTER_STATE", "/env/lugh"}})
                                    .load({"--config", path.string()})
                                    .value;
  EXPECT_EQ(from_environment.port, 8101);
  EXPECT_EQ(from_environment.tls_key, "/env/key.pem");
  EXPECT_EQ(from_environment.tls_certificate, "/c.pem");
  EXPECT_EQ(from_environment.state_directory, "/env/lugh");

  const auto from_cli = Loader({{"LUGH_HTTPS_LISTEN_PORT", "8101"}, {"LUGH_CLUSTER_STATE", "/env/lugh"}})
                            .load(with_config(path.string(), {"--https-listen-port", "443", "--cluster-state", "/cli/lugh"}))
                            .value;
  EXPECT_EQ(from_cli.port, 443);
  EXPECT_EQ(from_cli.tls_certificate, "/etc/lugh/cert.pem");
  EXPECT_EQ(from_cli.state_directory, "/cli/lugh");
}

TEST(Config, TheEnvironmentCanNameTheFile) {
  TempDirectory dir;
  const auto path = dir.write("elsewhere.yaml", "https: { listen: { port: 8102 } }\n");
  EXPECT_EQ(Loader({{"LUGH_CONFIG", path.string()}}).load(with_tls()).value.port, 8102);
}

TEST(Config, TheDefaultPathIsReadOnlyIfItExists) {
  TempDirectory dir;
  const auto path = dir.write("config.yaml", "https: { listen: { port: 8103 } }\n");
  EXPECT_EQ(Loader({}, path.string()).load(with_tls()).value.port, 8103);

  const auto absent = Loader({}, (dir.path() / "missing.yaml").string()).load(with_tls());
  ASSERT_TRUE(absent.ok) << absent.error;
  EXPECT_EQ(absent.value.port, 8443);
}

TEST(Config, ANamedFileThatIsMissingIsAnError) {
  const auto result = Loader().load(with_config("/nonexistent/config.yaml"));
  EXPECT_FALSE(result.ok);
  EXPECT_NE(result.error.find("/nonexistent/config.yaml"), std::string::npos);
}

TEST(Config, UnknownKeysAreWarnedNotRead) {
  TempDirectory dir;
  const auto path = dir.write("config.yaml", "https: { listen: { prot: 80 } }\n");
  Loader load;
  const auto result = load.load(with_config(path.string()));
  ASSERT_TRUE(result.ok) << result.error;
  EXPECT_EQ(result.value.port, 8443);
  ASSERT_EQ(load.warnings().size(), 1u);
  EXPECT_NE(load.warnings()[0].find("https.listen.prot"), std::string::npos);
}

TEST(Config, BadValuesAreRefusedSayingWhereTheyCameFrom) {
  TempDirectory dir;
  const auto path = dir.write("config.yaml", "oauth: { issuer: \"http://id.example.com\" }\n");
  const auto file_result = Loader().load(with_config(path.string()));
  EXPECT_FALSE(file_result.ok);
  EXPECT_NE(file_result.error.find("oauth.issuer"), std::string::npos);
  EXPECT_NE(file_result.error.find(path.string()), std::string::npos);

  const auto env_result = Loader({{"LUGH_HTTPS_LISTEN_PORT", "eighty"}}).load(with_tls());
  EXPECT_FALSE(env_result.ok);
  EXPECT_NE(env_result.error.find("LUGH_HTTPS_LISTEN_PORT"), std::string::npos);

  const auto cli_result = Loader().load(with_tls({"--https-listen-address", "id.example.com"}));
  EXPECT_FALSE(cli_result.ok);
  EXPECT_NE(cli_result.error.find("--https-listen-address"), std::string::npos);
  EXPECT_NE(cli_result.error.find("an IP address"), std::string::npos);
}

TEST(Config, RefusesValuesOutOfRange) {
  for (const auto* port : {"65536", "-1", "80x", "99999999999"}) EXPECT_FALSE(Loader().load(with_tls({"--https-listen-port", port})).ok) << port;
  for (const auto* port : {"65536", "-1"}) EXPECT_FALSE(Loader().load(with_tls({"--mtls-listen-port", port})).ok) << port;
}

TEST(Config, ABadNetworkIsAnError) {
  TempDirectory dir;
  const auto path = dir.write("config.yaml", "proxy: { trusted_networks: [10.0.0.1/8] }\n");
  const auto result = Loader().load(with_config(path.string()));
  EXPECT_FALSE(result.ok);
  EXPECT_NE(result.error.find("10.0.0.1/8"), std::string::npos);
  EXPECT_NE(result.error.find(path.string()), std::string::npos);
}

TEST(Config, AnEmptyListOfProxiesTrustsNone) {
  TempDirectory dir;
  const auto result = Loader().load(with_config(dir.write("config.yaml", "proxy: { trusted_networks: [] }\n").string()));
  ASSERT_TRUE(result.ok) << result.error;
  EXPECT_TRUE(result.value.trusted_proxies.empty());
}

TEST(Config, AnEmptyFileIsDefaults) {
  TempDirectory dir;
  const auto result = Loader().load(with_config(dir.write("config.yaml", "").string()));
  ASSERT_TRUE(result.ok) << result.error;
  EXPECT_EQ(result.value.port, 8443);
}

TEST(Config, MalformedYamlIsAnError) {
  TempDirectory dir;
  EXPECT_FALSE(Loader().load(with_config(dir.write("config.yaml", "https: [unclosed\n").string())).ok);
}

TEST(Config, TheIssuerAndClientSecrets) {
  const auto defaults = Loader().load(with_tls()).value;
  EXPECT_TRUE(defaults.issuer.empty());
  EXPECT_FALSE(defaults.allow_client_secrets);

  TempDirectory dir;
  const auto path = dir.write("config.yaml", "oauth: { issuer: \"https://id.example.com\", allow_client_secrets: true }\n");
  const auto from_file = Loader().load(with_config(path.string())).value;
  EXPECT_EQ(from_file.issuer, "https://id.example.com");
  EXPECT_TRUE(from_file.allow_client_secrets);
  EXPECT_EQ(Loader({{"LUGH_OAUTH_ISSUER", "https://lugh.example.org"}}).load(with_tls()).value.issuer, "https://lugh.example.org");

  for (const auto* bad : {"http://id.example.com", "https://id.example.com/", "https://id.example.com?x"}) {
    const auto refused = Loader().load(with_tls({"--oauth-issuer", bad}));
    EXPECT_FALSE(refused.ok) << bad;
    EXPECT_NE(refused.error.find("--oauth-issuer"), std::string::npos) << refused.error;
  }
}

TEST(Config, TheLdapListeners) {
  const auto none = Loader().load(with_tls()).value;
  EXPECT_EQ(none.ldap_port, 0);
  EXPECT_EQ(none.ldap_starttls_port, 0);
  EXPECT_EQ(none.ldap_most_pending, 8u);
  EXPECT_EQ(none.ldap_idle_seconds, 600u);
  EXPECT_FALSE(none.ldap_anonymous_bind) << "off unless asked for";

  TempDirectory dir;
  const auto path = dir.write(
      "config.yaml", "ldap: { listen: { port: 636 }, starttls: { listen: { port: 389 } }, base_dn: 'dc=example,dc=com', most_pending: 4, idle: 60 }\n");
  const auto config = Loader().load(with_config(path.string())).value;
  EXPECT_EQ(config.ldap_port, 636);
  EXPECT_EQ(config.ldap_starttls_port, 389);
  EXPECT_EQ(config.ldap_base_dn, "dc=example,dc=com");
  EXPECT_EQ(config.ldap_most_pending, 4u);
  EXPECT_EQ(config.ldap_idle_seconds, 60u);
  EXPECT_TRUE(Loader().load(with_config(dir.write("on.yaml", "ldap: { anonymous_bind: true }\n").string())).value.ldap_anonymous_bind);
  EXPECT_FALSE(Loader().load(with_config(dir.write("off.yaml", "ldap: { anonymous_bind: false }\n").string())).value.ldap_anonymous_bind);
  EXPECT_FALSE(Loader().load(with_config(dir.write("bad.yaml", "ldap: { anonymous_bind: perhaps }\n").string())).ok);

  // A listener needs to know the top of the tree, and is told it properly.
  EXPECT_FALSE(Loader().load(with_config(dir.write("a.yaml", "ldap: { listen: { port: 636 } }\n").string())).ok);
  EXPECT_FALSE(Loader().load(with_config(dir.write("b.yaml", "ldap: { starttls: { listen: { port: 389 } } }\n").string())).ok);
  EXPECT_FALSE(Loader().load(with_config(dir.write("c.yaml", "ldap: { listen: { port: 636 }, base_dn: 'not a dn' }\n").string())).ok);
  EXPECT_FALSE(Loader().load(with_config(dir.write("d.yaml", "ldap: { listen: { port: 70000 }, base_dn: 'dc=x' }\n").string())).ok);
  EXPECT_FALSE(Loader().load(with_config(dir.write("e.yaml", "ldap: { listen: { port: 636 }, base_dn: 'dc=x', most_pending: 0 }\n").string())).ok);
}

TEST(Config, ThePosixNumbers) {
  EXPECT_FALSE(Loader().load(with_tls()).value.ldap_uid_range);
  TempDirectory dir;
  const auto good =
      dir.write("g.yaml", "ldap: { posix: { uid_range: 10000-19999, gid_range: 20000-29999, primary_group: staff, home: '/srv/{name}', shell: /bin/zsh } }\n");
  const auto config = Loader().load(with_config(good.string())).value;
  ASSERT_TRUE(config.ldap_uid_range);
  EXPECT_EQ(config.ldap_uid_range->first, 10000u);
  EXPECT_EQ(config.ldap_uid_range->second, 19999u);
  EXPECT_EQ(config.ldap_gid_range->first, 20000u);
  EXPECT_EQ(config.ldap_primary_group, "staff");
  EXPECT_EQ(config.ldap_home, "/srv/{name}");
  EXPECT_EQ(config.ldap_shell, "/bin/zsh");

  const auto refused = [&](const std::string& name, const std::string& text) { return !Loader().load(with_config(dir.write(name, text).string())).ok; };
  EXPECT_TRUE(refused("a.yaml", "ldap: { posix: { uid_range: 1-2 } }\n")) << "all three go together";
  EXPECT_TRUE(refused("b.yaml", "ldap: { posix: { primary_group: staff } }\n"));
  EXPECT_TRUE(refused("c.yaml", "ldap: { posix: { uid_range: 5-1, gid_range: 1-5, primary_group: staff } }\n")) << "backwards";
  EXPECT_TRUE(refused("d.yaml", "ldap: { posix: { uid_range: 0-5, gid_range: 1-5, primary_group: staff } }\n")) << "root's is not given out";
  EXPECT_TRUE(refused("e.yaml", "ldap: { posix: { uid_range: many, gid_range: 1-5, primary_group: staff } }\n"));
  EXPECT_TRUE(refused("f.yaml", "ldap: { posix: { uid_range: 1-99999999999, gid_range: 1-5, primary_group: staff } }\n"));
}

TEST(Config, TheMtlsListener) {
  EXPECT_EQ(Loader().load(with_tls()).value.mtls_port, 0);
  TempDirectory dir;
  const auto path =
      dir.write("config.yaml", "oauth: { outbound_ca: /etc/lugh/outbound.pem }\nmtls: { listen: { port: 8444 }, tls: { ca: /etc/lugh/clients.pem } }\n");
  const auto config = Loader().load(with_config(path.string())).value;
  EXPECT_EQ(config.mtls_port, 8444);
  EXPECT_EQ(config.tls_client_ca, "/etc/lugh/clients.pem");
  EXPECT_EQ(config.outbound_ca, "/etc/lugh/outbound.pem");
  EXPECT_FALSE(Loader().load(with_tls({"--mtls-listen-port", "70000"})).ok);
  // The HTTPS listener never asks for a client certificate, so a CA for it is refused, not ignored.
  const auto https_ca = Loader().load(with_config(dir.write("ca.yaml", "https: { tls: { ca: /etc/lugh/clients.pem } }\n").string()));
  EXPECT_FALSE(https_ca.ok);
  EXPECT_NE(https_ca.error.find("mtls.tls.ca"), std::string::npos) << https_ca.error;
}

// Each is accepted until its own setting refuses it, and the installed configuration names it.
TEST(Config, EveryRelaxationIsRefusedByItsOwnSetting) {
  std::ifstream in(std::string(LUGH_SOURCE_DIR) + "/deploy/config.yaml.in");
  const std::string installed((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  dannan::config::Reader reader;
  dannan::supervise::add_program_settings(reader, "LUGH");
  ConfigLoader::add_settings(reader);
  MapEnvironment environment(std::map<std::string, std::string>{{"LUGH_TLS_RELAXATIONS_TOKENS_ES256_REFUSE", "true"}});
  reader.environment = &environment;
  const auto settings = reader.read(with_tls());
  bool listed = false;
  for (const auto& one : ConfigLoader::relaxations()) {
    listed = listed || one.name == "tokens.es256";
    EXPECT_EQ(ConfigLoader::relaxation(settings, one.name).refuse, one.name == "tokens.es256") << one.name;
    EXPECT_NE(installed.find(one.name), std::string::npos) << one.name;
  }
  EXPECT_TRUE(listed);
  EXPECT_THROW(ConfigLoader::relaxation(settings, "tokens.rs256"), std::logic_error);
}

// The configuration a package installs (deploy/config.yaml.in, its paths the Debian layout's):
// complete for a production node, so neither the unit nor init needs a flag, and refused, naming
// the setting, until the operator sets the issuer.
TEST(Config, TheInstalledConfigurationWaitsOnlyForTheIssuer) {
  std::ifstream in(std::string(LUGH_SOURCE_DIR) + "/deploy/config.yaml.in");
  ASSERT_TRUE(in) << "deploy/config.yaml.in";
  std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  for (const auto& [from, to] : {std::pair<std::string, std::string>{"@LUGH_CONFDIR@", "/etc/lugh"}, {"@LUGH_SHAREDIR@", "/usr/share/lugh"}}) {
    for (auto at = text.find(from); at != std::string::npos; at = text.find(from, at)) text.replace(at, from.size(), to);
  }
  ASSERT_EQ(text.find('@'), std::string::npos) << "every placeholder is filled";
  TempDirectory dir;
  const auto path = dir.write("config.yaml", text).string();

  for (const auto& arguments : {Arguments{"--config", path}, Arguments{"--config", path, "init"}}) {
    const auto unset = Loader().load(arguments);
    EXPECT_FALSE(unset.ok);
    EXPECT_NE(unset.error.find("oauth.issuer"), std::string::npos) << unset.error;
  }

  Loader loader({{"LUGH_OAUTH_ISSUER", "https://login.example.com"}});
  const auto set = loader.load({"--config", path});
  ASSERT_TRUE(set.ok) << set.error;
  std::string warned;
  for (const auto& warning : loader.warnings()) warned += warning + "\n";
  EXPECT_TRUE(warned.empty()) << "every key is one Lugh knows:\n" << warned;
  const auto& config = set.value;
  EXPECT_EQ(config.issuer, "https://login.example.com");
  EXPECT_EQ(config.port, 443);
  EXPECT_EQ(config.address, "0.0.0.0");
  EXPECT_EQ(config.tls_certificate, "/etc/lugh/tls/cert.pem");
  EXPECT_EQ(config.tls_key, "/etc/lugh/tls/key.pem");
  EXPECT_EQ(config.state_directory, "/var/lib/lugh");
  EXPECT_EQ(config.static_directory, "/usr/share/lugh/dashboard");
  EXPECT_FALSE(config.allow_client_secrets);
  EXPECT_EQ(config.mtls_port, 0);
  EXPECT_EQ(config.ldap_port, 0);
}
