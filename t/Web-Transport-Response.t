use strict;
use warnings;
use Path::Tiny;
use lib glob path (__FILE__)->parent->parent->child ('t_deps/lib');
use lib glob path (__FILE__)->parent->parent->child ('t_deps/modules/*/lib');
use Test::More;
use Test::X1;
use Errno qw(ECONNRESET ECONNREFUSED);
use Streams::IOError;
use Web::Transport::Response;

test {
  my $c = shift;
  my $res = bless {headers => [
    ['Hoge', 'abc', 'hoge'],
    ['Foo', 'X', 'foo'],
    ['HOGE', 'zzz', 'hoge'],
    ['bac', '', 'bac'],
    ['xyz', '', 'xyz'],
    ['xyz', '0', 'xyz'],
  ]}, 'Web::Transport::Response';
  is $res->header ('hoge'), 'abc, zzz';
  is $res->header ('hoGE'), 'abc, zzz';
  is $res->header ('hoge'), 'abc, zzz';
  is_deeply $res->header_all ('HOGE'), ['abc', 'zzz'];
  is_deeply $res->header_all ('hoGE'), ['abc', 'zzz'];
  is_deeply $res->header_all ('hoge'), ['abc', 'zzz'];
  is $res->header ('foO'), 'X';
  is_deeply $res->header_all ('foO'), ['X'];
  is $res->header ('bac'), '';
  is_deeply $res->header_all ('bac'), [''];
  is $res->header ('xyz'), ', 0';
  is_deeply $res->header_all ('xyz'), ['', '0'];
  is $res->header ('foo2'), undef;
  is_deeply $res->header_all ('foo2'), [];
  is $res->header (':'), undef;
  is_deeply $res->header_all (':'), [];
  done $c;
} n => 16, name => 'header';

test {
  my $c = shift;
  for my $status (408, 429, 500, 502, 503, 504) {
    ok bless({status => $status}, 'Web::Transport::Response')
        ->is_transient_status, "status $status";
  }
  for my $status (0, 200, 304, 400, 403, 404, 501) {
    ok !bless({status => $status}, 'Web::Transport::Response')
        ->is_transient_status, "status $status";
  }
  done $c;
} n => 13, name => 'is_transient_status';

test {
  my $c = shift;
  {
    my $res = bless {
      failed => 1,
      error => Streams::IOError->new_from_errno_and_message
          (ECONNRESET, 'Connection reset'),
    }, 'Web::Transport::Response';
    ok $res->is_transient_error, 'reset';
  }
  {
    my $res = bless {
      failed => 1,
      error => Streams::IOError->new_from_errno_and_message
          (ECONNREFUSED, 'Connection refused'),
    }, 'Web::Transport::Response';
    ok $res->is_transient_error, 'refused';
  }
  {
    my $res = bless {failed => 1, message => 'Connection refused'},
        'Web::Transport::Response';
    ok $res->is_transient_error, 'refused message';
  }
  {
    my $res = bless {failed => 1, message => 'SSL certificate verify failed'},
        'Web::Transport::Response';
    ok !$res->is_transient_error, 'certificate';
  }
  {
    my $res = bless {failed => 1, message => "Can't resolve host |foo|"},
        'Web::Transport::Response';
    ok !$res->is_transient_error, 'dns';
  }
  {
    my $res = bless {status => 200}, 'Web::Transport::Response';
    ok !$res->is_transient_error, 'not an error';
  }
  done $c;
} n => 6, name => 'is_transient_error';

run_tests;

=head1 LICENSE

Copyright 2016-2020 Wakaba <wakaba@suikawiki.org>.

This library is free software; you can redistribute it and/or modify
it under the same terms as Perl itself.

=cut
