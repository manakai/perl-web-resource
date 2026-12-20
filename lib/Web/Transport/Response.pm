package Web::Transport::Response;
use strict;
use warnings;
use overload '""' => 'stringify', fallback => 1;
our $VERSION = '3.0';
use Errno qw(ECONNRESET ECONNREFUSED ETIMEDOUT EPIPE EHOSTUNREACH
             ENETUNREACH);
use Web::Transport::TypeError;

push our @CARP_NOT, qw(
  Web::Transport::TypeError
  Web::Transport::BasicClient
);

sub new_from_error ($$) {
  if (UNIVERSAL::isa ($_[1], 'Web::Transport::ProtocolError::WebSocketClose')) {
    return bless {
      ws => 1,
      failed => ! $_[1]->ws_cleanly,
      status => $_[1]->ws_status,
      reason => $_[1]->ws_reason,
      cleanly => $_[1]->ws_cleanly,
      error => $_[1],
    }, $_[0];
  } else {
    return bless {
      failed => 1,
      error => $_[1],
    }, $_[0];
  }
} # new_from_error

sub is_network_error ($) {
  return $_[0]->{failed} && !$_[0]->{ws};
} # is_network_error

sub is_reset_error ($) {
  return $_[0]->is_network_error && (
    defined $_[0]->{error}
      ? do {
        require Web::Transport::ProtocolError;
        Web::Transport::ProtocolError->is_error ($_[0]->{error});
      } : $_[0]->{reset}
  );
} # is_reset_error

sub network_error_message ($) {
  return undef unless $_[0]->is_network_error;
  return defined $_[0]->{error} ? $_[0]->{error}->message : $_[0]->{message} // '(unknown network error)';
} # network_error_message

## Returns whether the response indicates a failure that can be fixed
## by sending the same request again, e.g. a temporary connection
## problem.
sub is_transient_error ($) {
  my ($self) = @_;
  return 0 unless $self->is_network_error;
  return 1 if $self->is_reset_error;

  my $error = $self->{error};
  if (defined $error and UNIVERSAL::isa ($error, 'Streams::IOError') and
      $error->errno) {
    my $errno = $error->errno;
    for my $transient (ECONNRESET, ECONNREFUSED, ETIMEDOUT, EPIPE,
                       EHOSTUNREACH, ENETUNREACH) {
      return 1 if $errno == $transient;
    }
    return 0;
  }

  my $message = $self->network_error_message // '';
  $message =~ tr/A-Z/a-z/;
  ## Errors that are not fixed by retrying.
  return 0 if $message =~ m{certificate|ssl|tls|icann_name_collision|no such host};
  return 1 if $message =~ m{refused|reset|timed out|timeout|broken pipe|unreachable|temporary failure|incomplete|closed without response};
  return 0;
} # is_transient_error

## Returns whether the HTTP status indicates a temporary server-side
## failure.
sub is_transient_status ($) {
  my ($self) = @_;
  my $status = $self->status;
  return 1 if $status == 408 or $status == 429 or
      $status == 500 or $status == 502 or
      $status == 503 or $status == 504;
  return 0;
} # is_transient_status

sub status ($) {
  return 0 if $_[0]->{ws} and $_[0]->{ws} == 1;
  return $_[0]->{status} || 0;
} # status

## HTTP::Response compatibility
*code = \&status;

## HTTP::Response compatibility
sub is_success ($) {
  return 0 if $_[0]->{failed} || ($_[0]->{ws} && $_[0]->{ws} == 1);
  return (200 <= $_[0]->{status} and $_[0]->{status} <= 299);
} # is_success

## HTTP::Response compatibility
sub is_error ($) {
  return 1 if $_[0]->{failed};
  return (400 <= $_[0]->{status} and $_[0]->{status} <= 599);
} # is_error

sub status_text ($) {
  return defined $_[0]->{status_text} ? $_[0]->{status_text} : defined $_[0]->{reason} ? $_[0]->{reason} : '';
} # status_text

## HTTP::Response compatibility
sub status_line ($) {
  return $_[0]->status . ' ' . $_[0]->status_text;
} # status_line

sub ws_messages ($) {
  return $_[0]->{messages}; # or undef
} # ws_messages

sub ws_code ($) {
  if ($_[0]->{ws} and $_[0]->{ws} == 1) {
    return $_[0]->{status};
  } else {
    return 1006;
  }
} # ws_code

sub ws_reason ($) {
  if ($_[0]->{ws} and $_[0]->{ws} == 1) {
    return $_[0]->{reason};
  } else {
    return '';
  }
} # ws_reason

sub ws_closed_cleanly ($) {
  return $_[0]->{cleanly};
} # ws_closed_cleanly

sub ws_send_binary ($;$$) {
  return Promise->reject (Web::Transport::TypeError->new ("Not allowed"))
      unless defined $_[0]->{ws_send_binary};
  return $_[0]->{ws_send_binary}->($_[1], $_[2]);
} # ws_send_binary

sub ws_send_text ($;$$) {
  return Promise->reject (Web::Transport::TypeError->new ("Not allowed"))
      unless defined $_[0]->{ws_send_text};
  return $_[0]->{ws_send_text}->($_[1], $_[2]);
} # ws_send_text

sub ws_close ($;$$) {
  unless (defined $_[0]->{ws_close}) {
    return $_[0]->{ws_closed}->then (sub {
      return Web::Transport::Response->new_from_error ($_[0]);
    }) if defined $_[0]->{ws_closed};
    return Promise->reject (Web::Transport::TypeError->new ("Not allowed"));
  }
  delete $_[0]->{$_} for qw(send_ws_binary send_ws_text);
  return (delete $_[0]->{ws_close})->($_[1], $_[2]);
} # ws_close

# XXX need header name list API

sub header ($$) {
  my $name = $_[1];
  $name =~ tr/A-Z/a-z/; ## ASCII case-insensitive
  my @value;
  for (@{$_[0]->{headers}}) {
    if ($_->[2] eq $name) {
      push @value, $_->[1];
    }
  }
  return join ', ', @value if @value;
  return undef;
} # header

sub header_all ($$) {
  my $name = $_[1];
  $name =~ tr/A-Z/a-z/; ## ASCII case-insensitive
  return [map { $_->[1] } grep { $_->[2] eq $name } @{$_[0]->{headers}}];
} # header_all

sub body_stream ($) {
  die Web::Transport::TypeError->new ("|body_stream| is not available")
      unless defined $_[0]->{body_stream};
  return $_[0]->{body_stream};
} # body_stream

sub body_bytes ($) {
  unless (defined $_[0]->{body}) {
    die Web::Transport::TypeError->new ("|body_bytes| is not available")
        if defined $_[0]->{body_stream};
    return undef;
  }
  return join '', map { $$_ } @{$_[0]->{body}};
} # body_bytes

## HTTP::Response compatibility
sub content ($) {
  unless (defined $_[0]->{body}) {
    die Web::Transport::TypeError->new ("|body_bytes| is not available")
        if defined $_[0]->{body_stream};
    return '';
  }
  return join '', map { $$_ } @{$_[0]->{body}};
} # content

sub incomplete ($) {
  return $_[0]->{incomplete};
} # incomplete

## HTTP::Response compatibility
sub as_string ($) {
  my $self = $_[0];
  return 'HTTP/1.1 ' . $self->status_line . "\x0D\x0A" .
      (join '', map { "$_->[0]: $_->[1]\x0D\x0A" } @{$_[0]->{headers}}) .
      "\x0D\x0A" .
      $_[0]->content;
} # as_string

sub stringify ($) {
  my $self = $_[0];
  if ($self->{ws}) {
    if ($self->{ws} == 2) {
      return "WS handshake error: @{[$self->status_line]}";
    } elsif (defined $self->{error}) {
      return $self->{error}->name . ': ' . $self->{error}->message;
    } else {
      return sprintf "WS closed (%d |%s| failed = %d, cleanly = %d)",
          $self->{status}, $self->{reason},
          $self->{failed} ? 1 : 0, $self->{cleanly} ? 1 : 0;
    }
  } elsif ($self->is_network_error) {
    if (defined $self->{error}) {
      return "Network error: $self->{error}";
    } else {
      return "Network error: @{[$self->network_error_message]}";
    }
  } else {
    return "Response: @{[$self->status_line]}";
  }
} # stringify

1;

=head1 LICENSE

Copyright 2016-2020 Wakaba <wakaba@suikawiki.org>.

This library is free software; you can redistribute it and/or modify
it under the same terms as Perl itself.

=cut
