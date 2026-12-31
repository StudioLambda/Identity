# Builds the configuration of a conformance run from what the `seed` example printed:
# where Identity is, the two clients, and how the suite's browser signs the user in.

def login($image): {
  task: "Sign in",
  optional: true,
  match: "https://localhost:9443/login*",
  commands: ($image + [
    ["text", "name", "email", .email],
    ["text", "name", "password", .password],
    ["click", "css", "button[type=submit]"]
  ])
};

def consent: {
  task: "Approve",
  optional: true,
  match: "https://localhost:9443/consent*",
  commands: [["click", "css", "button[value=approve]"]]
};

def callback: {
  task: "Return to the client",
  match: "*/test/*/callback*",
  commands: [["wait", "id", "submission_complete", 10]]
};

def flow($image): [{
  match: "https://localhost:9443/oauth/authorize*",
  tasks: [login($image), consent, callback]
}, {
  match: "https://localhost:9443/oauth/logout*",
  tasks: [{ task: "Return to the client", match: "*/test/*/post_logout_redirect*" }]
}];

# The suite wants a picture of the page for a person to look at. This stores the page.
def picture($kind; $text): ["wait", "xpath", "//*", 10, $text, $kind];

def second_login: {
  browser: flow([picture("update-image-placeholder-optional"; "Sign in")])
};

def refusal: {
  browser: [{
    match: "https://localhost:9443/oauth/authorize*",
    tasks: [{
      task: "Our own error page",
      match: "https://localhost:9443/oauth/authorize*",
      commands: [picture("update-image-placeholder"; "This sign-in request is not valid")]
    }]
  }]
};

{
  alias: "identity",
  description: "Identity",
  server: { discoveryUrl: "https://localhost:9443/.well-known/openid-configuration" },
  client: .client,
  client_secret_post: .client,
  client2: .client2,
  browser: flow([]),
  override: {
    "oidcc-prompt-login": second_login,
    "oidcc-max-age-1": second_login,
    "oidcc-ensure-registered-redirect-uri": refusal,
    # The good address is only in the request object, which Identity does not read.
    "oidcc-ensure-request-object-with-redirect-uri": refusal
  }
}
