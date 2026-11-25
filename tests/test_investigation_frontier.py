"""Pure frontier regressions: untrusted content, safety rules, evidence handling. No I/O."""
import json
import shlex
import unittest

from orchestrator.investigation_frontier import (
    Frontier, Response, command_for, extract, parse_response, starts_for, template, unsafe,
)
from memory.autonomous_runs import command_digest
from worker.policy import validate_worker_command

ORIGIN = 'http://192.0.2.10:8080'
SCOPE = {'targets': ['192.0.2.10'], 'ports': [8080]}


def response(body='', status=200, kind='text/html', **headers):
    return Response(status, {'content-type': [kind], **{k.replace('_', '-'): [v] for k, v in headers.items()}}, body)


def links(*items):
    return response(''.join(f'<a href="{item}">x</a>' for item in items))


def urls(frontier):
    return [item.url.removeprefix(ORIGIN) for item in frontier.ranked()]


class ParsingTests(unittest.TestCase):
    def test_compound_and_joined_verbs_are_recognised(self):
        from orchestrator.investigation_frontier import unsafe
        for path, query in (('/createdb', ''), ('/deleteUser', ''), ('/api/deleteuser', 'id=5'), ('/user_delete.php', ''), ('/accountRemove', ''), ('/item-delete/5', ''),
                            ('/resetPassword', ''), ('/api/v1/cancelOrder/7', ''), ('/LogoutAll', ''), ('/x', 'do=removeItem'), ('/x', 'deleteAll=1'), ('/user/DELETE', ''),
                            ('/HTTPReset', ''), ('/delete_user', ''), ('/remove-item', ''), ('/logoutall', ''), ('/supprimerCompte', ''), ('/compte_supprimer.php', '')):
            self.assertTrue(unsafe(path, query), (path, query))
        for path, query in (('/created', ''), ('/deleted-items', ''), ('/removed', ''), ('/updates', ''), ('/addresses', ''), ('/dropdown', ''), ('/startups', ''), ('/payments', ''),
                            ('/resets', ''), ('/stopwords', ''), ('/x', 'sort=created_at'), ('/x', 'filter=createdBy'), ('/cancelled', ''), ('/creators', ''), ('/clearance', ''),
                            ('/cancellation', ''), ('/resetting', ''), ('/destroyers', ''), ('/rebooting', ''), ('/authors', ''), ('/last_updated', ''), ('/closed', ''), ('/approvals', ''), ('/bankAccounts', '')):
            self.assertFalse(unsafe(path, query), (path, query))

    def test_state_changing_links_are_recognised_in_french_too(self):
        from orchestrator.investigation_frontier import unsafe
        for path, query in (('/compte/supprimer/5', ''), ('/deconnexion', ''), ('/panier', 'action=vider'), ('/utilisateur/desactiver.php', ''), ('/supprimer_fichier', 'id=1'),
                            ('/commande/annuler', ''), ('/Supprimer/5', ''), ('/x', 'valider=1')):
            self.assertTrue(unsafe(path, query), path)
        for path in ('/compte', '/commandes/5', '/produits', '/aide/suppressions-recentes', '/envois'):
            self.assertFalse(unsafe(path), path)

    def test_interim_heads_and_program_trailer_are_not_content(self):
        raw = ('HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody'
               '\nARIA_HTTP_STATUS:200\n')
        parsed = parse_response(raw)
        self.assertEqual((parsed.status, parsed.body, parsed.kind), (200, 'body', 'text'))

    def test_output_that_is_not_a_response_is_unusable(self):
        for raw in ('', 'curl: (7) refused', '{"a":1}', 'HTTP/1.1 abc\r\n\r\n', 'HTTP/1.1 100 Continue\r\n\r\n'):
            with self.subTest(raw=raw):
                self.assertIsNone(parse_response(raw))

    def test_headers_without_a_colon_and_lf_only_heads_are_tolerated(self):
        parsed = parse_response('HTTP/2 404\nbroken\nX-A: 1\n\nmissing')
        self.assertEqual((parsed.status, parsed.headers, parsed.body), (404, {'x-a': ['1']}, 'missing'))


class UntrustedContentTests(unittest.TestCase):
    NASTY = ['http://192.0.2.11:8080/x', 'http://192.0.2.10:9090/x', 'https://192.0.2.10:8080/x', '//198.51.100.1/x',
             'http://user:pw@192.0.2.10:8080/x', 'http://192.0.2.10:8080@evil.test/x', '\\\\192.0.2.10\\x',
             '/%2e%2e/%2e%2e/etc', '/a%0d%0aHost:x', 'file:///etc/passwd', 'data:text/html,x', 'javascript:alert(1)',
             '/;id', '/$(id)', '/`id`', '/a|b', '/a&b', '/a>b', "/a'b", '/a b', '/é', '/ok?x=$(id)', '/ok?x=a|b',
             '/ok?x=%24', 'http://[::1', 'http://192.0.2.10:99999/x', '/a//b', 'gopher://192.0.2.10:8080/x']

    def test_no_hostile_reference_is_ever_queued(self):
        frontier = Frontier([ORIGIN + '/'])
        before = set(frontier.queue)
        frontier.record(ORIGIN + '/', 'job', links(*self.NASTY))
        self.assertEqual(set(frontier.queue) - before, set())
        self.assertIn('http://192.0.2.11:8080', frontier.external)

    def test_every_proposable_url_passes_command_policy_unchanged(self):
        # Digests of proposed and executed commands must agree or a request could repeat.
        frontier = Frontier([ORIGIN + '/'])
        frontier.record(ORIGIN + '/', 'job', links('/a', '/a/', '/b?x=1', '/c?x=1&y=2', '/d?tab=-', '/~u/-x', '/e.json?v=1.2', *self.NASTY))
        self.assertGreater(len(frontier.queue), 6)
        for item in frontier.ranked():
            command = command_for(item.url)
            checked = validate_worker_command(command, SCOPE)
            self.assertEqual(checked.command, command)
            self.assertEqual(command_digest(checked.command), command_digest(command))
            self.assertEqual(shlex.split(command)[-1], item.url)
            self.assertFalse(shlex.split(command)[-1].startswith('-'))

    def test_one_representative_pair_is_requested_for_multi_parameter_links(self):
        frontier = Frontier([ORIGIN + '/'])
        frontier.record(ORIGIN + '/', 'job', links('/s?b=2&a=1', '/s?a=1&b=2'))
        self.assertEqual([u for u in urls(frontier) if u.startswith('/s?')], ['/s?a=1'])

    def test_state_changing_links_are_left_for_a_human(self):
        for path, query in [('/logout', ''), ('/admin/delete', 'id=1'), ('/cart/add', ''), ('/x', 'action=delete'), ('/x', 'remove=1'),
                            ('/users/5/delete', ''), ('/delete_user', ''), ('/sign-out', ''), ('/account/close', ''), ('/reset.php', '')]:
            with self.subTest(path=path, query=query):
                self.assertTrue(unsafe(path, query))
        for path, query in [('/', ''), ('/products/1', ''), ('/checkout', ''), ('/settings', ''), ('/search', 'q=shoe'),
                            ('/users/5/edit', ''), ('/starter', ''), ('/additional', ''), ('/api/v1/health', '')]:
            with self.subTest(path=path, query=query):
                self.assertFalse(unsafe(path, query))
        frontier = Frontier([ORIGIN + '/'])
        frontier.record(ORIGIN + '/', 'job', links('/logout', '/ok'))
        self.assertEqual(frontier.skipped['/logout'], 'possible_state_change')
        self.assertNotIn('/logout', urls(frontier))
        self.assertIn('/logout', frontier.known)

    def test_infinite_spaces_are_sampled(self):
        frontier = Frontier([ORIGIN + '/'])
        frontier.record(ORIGIN + '/', 'job', links(*[f'/item/{n}' for n in range(50)], *[f'/cal?month={n}' for n in range(50)],
                                                  '/l/l/l', '/a/b/c/d/e/f/g'))
        self.assertEqual(sum(u.startswith('/item/') for u in urls(frontier)), 2)
        self.assertEqual(sum(u.startswith('/cal') for u in urls(frontier)), 2)
        self.assertEqual(frontier.skipped['/l/l/l'], 'depth_or_repetition')
        self.assertEqual(frontier.skipped['/a/b/c/d/e/f/g'], 'depth_or_repetition')

    def test_queue_is_bounded_and_says_so(self):
        frontier = Frontier([ORIGIN + '/'])
        for batch in range(3):
            frontier.record(f'{ORIGIN}/p{batch}', f'job{batch}', links(*[f'/w{batch}x{n}y' for n in range(500)]))
        self.assertLessEqual(len(frontier.queue), 500)
        self.assertTrue(frontier.surface()['queue_truncated'])


class ExtractionTests(unittest.TestCase):
    def test_html_references_base_refresh_comments_and_forms(self):
        found = extract(response('<base href="/p/"><a href="n">x</a><!-- <a href="/old"> --><iframe src="w"></iframe>'
                                 '<meta http-equiv=Refresh content="3; url=/s"><form action="/go" method=get><input name=q></form>'
                                 '<form action="/send" method=POST><input name=email></form><script src="/a.js"></script>'))
        self.assertEqual(found.base, '/p/')
        self.assertLessEqual({'n', '/old', 'w', '/s', '/go', '/a.js'}, set(found.links))
        self.assertNotIn('/send', found.links)
        self.assertEqual(found.scripts, ['/a.js'])
        self.assertEqual(found.forms[1], {'action': '/send', 'method': 'post', 'fields': ['email']})

    def test_openapi_lists_concrete_gets_and_declares_the_rest(self):
        spec = {'openapi': '3', 'paths': {'/a': {'get': {}}, '/a/{id}': {'get': {}}, '/b': {'post': {}}}}
        found = extract(response(json.dumps(spec), kind='application/json'))
        self.assertEqual(found.links, ['/a'])
        self.assertEqual(set(found.declared), {'/a/{id}', '/b'})

    def test_json_links_templates_and_truncated_documents(self):
        found = extract(response('{"next":"/n/5","t":"/f{?q}","u":"/v/{id}","m":"text/plain","s":"/has space"}', kind='application/hal+json'))
        self.assertEqual(set(found.links), {'/n/5', '/f'})
        self.assertEqual(found.declared, ['/v/{id}'])
        self.assertEqual(extract(response('{"a":"/cut","b":"/of', kind='application/json')).links, ['/cut'])

    def test_javascript_literals_templates_constants_and_joins(self):
        js = ('const B="/v2";g(`${B}/devices`);g(`${B}/devices/${x.id}/log`);h("/users/"+u.id+"/prefs");k("/t/"+id);'
              'f("/deep/"+"path");r("/dash/:id");s("./chunk.js");m="application/json";c="//cdn.test/x";p=`/part-${z}.js`')
        found = extract(response(js, kind='application/javascript'))
        self.assertLessEqual({'/v2/devices', '/deep/path', './chunk.js'}, set(found.links))
        self.assertEqual(set(found.declared), {'/v2/devices/{id}/log', '/users/{id}/prefs', '/t/{id}', '/dash/:id'})
        self.assertFalse([item for item in found.links if 'cdn' in item or 'json' in item or 'part' in item])

    def test_a_name_bound_to_two_paths_resolves_to_neither(self):
        found = extract(response('a="/x";a="/y";k(`${a}/z`)', kind='text/javascript'))
        self.assertNotIn('/x/z', found.links)
        self.assertNotIn('/y/z', found.links)

    def test_headers_robots_and_sitemaps(self):
        found = extract(Response(302, {'location': ['/to'], 'link': ['</n>; rel="next", </s>; rel="x"']}, ''))
        self.assertEqual(found.links, ['/to', '/n', '/s'])
        robots = extract(response('User-agent: *\nDisallow: /in/\nAllow: /ok\nSitemap: http://192.0.2.10:8080/m.xml', kind='text/plain'))
        self.assertEqual(robots.links, ['/in/', '/ok', 'http://192.0.2.10:8080/m.xml'])
        self.assertEqual(extract(response('<urlset><loc> /q </loc></urlset>', kind='application/xml')).links, ['/q'])

    def test_binary_and_malformed_bodies_do_not_raise(self):
        self.assertEqual(extract(response('/not/a/link', kind='application/octet-stream')).links, [])
        for body, kind in (('<a href="/x"><![bad', 'text/html'), ('[' * 5000, 'application/json'), ('`${', 'text/javascript')):
            extract(response(body, kind=kind))


class EvidenceTests(unittest.TestCase):
    def test_a_404_withdraws_a_claim_without_losing_it(self):
        frontier = Frontier([ORIGIN + '/'])
        frontier.record(ORIGIN + '/', 'j1', links('/gone', '/o/5'))
        self.assertIn('/gone', frontier.surface()['known'])
        frontier.record(ORIGIN + '/gone', 'j2', response('', 404))
        frontier.record(ORIGIN + '/o/5', 'j3', response('', 404))
        surface = frontier.surface()
        self.assertNotIn('/gone', surface['known'])
        self.assertIn('/gone', surface['absent_on_get'])
        self.assertIn('/o/{id}', surface['known'])  # a missing object does not disprove its route
        frontier.record(ORIGIN + '/again', 'j4', links('/gone'))
        self.assertNotIn('/gone', frontier.surface()['known'])
        frontier.record(ORIGIN + '/gone', 'j5', response('back'))  # newer evidence wins
        self.assertIn('/gone', frontier.surface()['known'])

    def test_identical_pages_add_their_links_once(self):
        # A catch-all shell served below every path would otherwise invent one relative link per path.
        frontier = Frontier([ORIGIN + '/'])
        frontier.record(ORIGIN + '/a', 'j1', links('rel'))
        self.assertIn('/rel', urls(frontier))
        size = len(frontier.queue)
        frontier.record(ORIGIN + '/b/c', 'j2', links('rel'))
        self.assertEqual(len(frontier.queue), size)
        self.assertNotIn('/b/rel', urls(frontier))

    def test_a_source_that_guesses_wrong_loses_priority(self):
        frontier = Frontier([ORIGIN + '/'])
        # Offered first, so only its record of wrong guesses can put it behind the other source.
        frontier.record(ORIGIN + '/x.js', 'bad', response('a("/f1");a("/f2");a("/f3");a("/f4")', kind='text/javascript'))
        frontier.record(ORIGIN + '/', 'good', links('/real1', '/real2'))
        order = urls(frontier)
        self.assertLess(order.index('/f4'), order.index('/real2'))
        for name in ('f1', 'f2', 'f3'):
            frontier.record(f'{ORIGIN}/{name}', 'j' + name, response('', 404))
        order = urls(frontier)
        self.assertLess(order.index('/real2'), order.index('/f4'))

    def test_unconfirmed_fragments_yield_to_the_confirmed_route(self):
        frontier = Frontier([ORIGIN + '/'])
        frontier.record(ORIGIN + '/a.js', 'j1', response('g(`/accounts/${a}/rows`)', kind='text/javascript'))
        self.assertIn('/accounts/{id}/rows', frontier.surface()['known'])
        frontier.record(ORIGIN + '/api/accounts/4/rows', 'j2', response('{}', kind='application/json'))
        surface = frontier.surface()
        self.assertIn('/api/accounts/{id}/rows', surface['known'])
        self.assertNotIn('/accounts/{id}/rows', surface['known'])
        self.assertEqual(surface['likely_fragments'], ['/accounts/{id}/rows'])

    def test_access_control_and_parameters_come_from_receipts(self):
        frontier = Frontier([ORIGIN + '/'])
        frontier.record(ORIGIN + '/o/7', 'j1', response('', 403))
        frontier.record(ORIGIN + '/s?q=1', 'j2', response('r'))
        surface = frontier.surface()
        self.assertEqual(surface['access_controlled'], ['/o/{id}'])
        entry = next(item for item in surface['endpoints'] if item['path'] == '/s')
        self.assertEqual((entry['parameters'], entry['job_ids'], entry['statuses']), (['q'], ['j2'], [200]))
        self.assertEqual(surface['verification'], 'unverified_surface_map')

    def test_rebuilding_from_the_same_receipts_is_identical(self):
        receipts = [('/', links('/a', '/b/1', '/c?x=1', '/logout')), ('/a', response('', 404)), ('/b/1', links('/b/2', '/d')),
                    ('/c?x=1', response('g(`/z/${i}`)', kind='text/javascript'))]
        def build():
            frontier = Frontier([ORIGIN + '/'])
            for index, (path, reply) in enumerate(receipts):
                frontier.record(ORIGIN + path, f'j{index}', reply)
            return frontier
        first, second = build(), build()
        self.assertEqual(urls(first), urls(second))
        self.assertEqual(json.dumps(first.surface(), sort_keys=True), json.dumps(second.surface(), sort_keys=True))

    def test_an_origin_that_never_answered_gets_no_further_seed_requests(self):
        frontier = Frontier(['http://192.0.2.10:4711/', ORIGIN + '/'])
        frontier.fail('http://192.0.2.10:4711/')
        self.assertFalse([item.url for item in frontier.ranked() if ':4711' in item.url])
        self.assertIn('http://192.0.2.10:4711/robots.txt', frontier.skipped)
        self.assertIn(ORIGIN + '/robots.txt', [item.url for item in frontier.ranked()])
        frontier.record(ORIGIN + '/', 'j', links('/a', '/b'))
        frontier.fail(ORIGIN + '/a')  # this origin answered before: one bad page changes nothing else
        self.assertIn(ORIGIN + '/robots.txt', [item.url for item in frontier.ranked()])

    def test_render_order_puts_pages_and_scripts_first(self):
        frontier = Frontier([ORIGIN + '/'])
        frontier.record(ORIGIN + '/z', 'j0', response('{}', kind='application/json'))
        frontier.record(ORIGIN + '/', 'j1', response('<script src="/a.js"></script>'))
        frontier.record(ORIGIN + '/a.js', 'j2', response('x', kind='text/javascript'))
        self.assertEqual(frontier.render_order([ORIGIN + '/']), [ORIGIN + '/', ORIGIN + '/a.js', ORIGIN + '/z'])

    def test_response_storage_is_bounded_and_says_so(self):
        frontier = Frontier([ORIGIN + '/'])
        for number in range(210):
            frontier.record(f'{ORIGIN}/p{number}x', f'j{number}', response(f'page {number}'))
        self.assertEqual(len(frontier.responses), 200)
        self.assertTrue(frontier.surface()['queue_truncated'])

    def test_earlier_failures_are_retried_last(self):
        frontier = Frontier([ORIGIN + '/'])
        frontier.failed_before(ORIGIN + '/flaky')
        frontier.record(ORIGIN + '/', 'j', links('/flaky', '/a/b/c/d/e'))
        self.assertEqual(urls(frontier)[-1], '/flaky')


class ActionTests(unittest.TestCase):
    def test_posts_are_inventory_and_never_queued(self):
        frontier = Frontier([ORIGIN + '/'])
        frontier.record(ORIGIN + '/u/5/edit', 'j', response('<form action="/u/5" method=post><input name=role></form>'
                                                           '<form action="http://198.51.100.9/pay" method=post><input name=c></form>'))
        self.assertEqual(frontier.surface()['actions'], [{'method': 'POST', 'path': '/u/{id}', 'fields': ['role'], 'source': 'j'}])
        self.assertNotIn('/u/5', urls(frontier))

    def attempt(self, method, path, **extra):
        return {'method': method, 'url': path if '://' in path else ORIGIN + path, 'kind': 'fetch', 'trigger': 'load',
                'page': ORIGIN + '/', 'answered': False, 'fields': [], **extra}

    def test_observed_gets_are_offered_and_other_methods_recorded(self):
        frontier = Frontier([ORIGIN + '/'])
        frontier.record(ORIGIN + '/', 'j', response('<script src="/a.js"></script>'))
        frontier.observe(ORIGIN + '/', [self.attempt('GET', '/rt/1'), self.attempt('DELETE', '/rt/1', fields=['why']),
                                        self.attempt('GET', 'http://198.51.100.9/x'), self.attempt('POST', 'http://198.51.100.9/y'),
                                        self.attempt('WEBSOCKET', 'ws://192.0.2.10:8080/w'), self.attempt('GET', '/logout')])
        self.assertIn('/rt/1', urls(frontier))
        self.assertNotIn('/logout', urls(frontier))
        self.assertEqual([(a['method'], a['path'], a['fields']) for a in frontier.surface()['actions']], [('DELETE', '/rt/{id}', ['why'])])

    def test_a_page_renders_after_its_scripts_and_again_only_for_new_answers(self):
        frontier = Frontier([ORIGIN + '/'])
        frontier.record(ORIGIN + '/', 'j1', response('<script src="/a.js"></script>'))
        self.assertEqual(frontier.renderable(), [])  # its script is still queued
        frontier.record(ORIGIN + '/a.js', 'j2', response('x', kind='text/javascript'))
        self.assertEqual(frontier.renderable(), [ORIGIN + '/'])
        frontier.observe(ORIGIN + '/', [self.attempt('GET', '/rows')])
        self.assertEqual(frontier.renderable(), [])
        frontier.record(ORIGIN + '/rows', 'j3', response('[]', kind='application/json'))
        self.assertEqual(frontier.renderable(), [ORIGIN + '/'])
        frontier.observe(ORIGIN + '/', [self.attempt('GET', '/rows', answered=True)])
        self.assertEqual(frontier.renderable(), [])

    def test_pages_without_behavior_or_success_are_not_rendered(self):
        frontier = Frontier([ORIGIN + '/'])
        frontier.record(ORIGIN + '/t', 'j1', response('<p>text</p>'))
        frontier.record(ORIGIN + '/f', 'j2', response('<form></form>', 403))
        self.assertEqual(frontier.renderable(), [])


class StartTests(unittest.TestCase):
    def policy(self, *assets):
        return {'program_policy': {'rules': {'assets': [
            {'host': host, 'path': path, 'ports': ports, 'schemes': schemes} for host, path, ports, schemes in assets]}}}

    def test_program_assets_define_the_starting_points(self):
        scope = self.policy(('app.example.test', '/shop', [443, 8443], ['https']), ('*.example.test', '/', [80], ['http']),
                            ('other.test', '/', [443], ['https']))
        self.assertEqual(starts_for('app.example.test', scope), ['https://app.example.test/shop', 'https://app.example.test:8443/shop',
                                                                 'http://app.example.test/'])
        self.assertEqual(starts_for('elsewhere.test', scope), [])

    def test_lab_targets_use_scoped_ports_and_url_targets_their_path(self):
        self.assertEqual(starts_for('192.0.2.10', {'ports': [80, 443, 8080]}),
                         ['https://192.0.2.10/', 'http://192.0.2.10/', 'http://192.0.2.10:8080/'])
        # Ports that never speak HTTP are skipped, likely web ports come first, unusual ones stay.
        self.assertEqual(starts_for('192.0.2.10', {'ports': [22, 4711, 3306, 8080, 445]}),
                         ['http://192.0.2.10:8080/', 'http://192.0.2.10:4711/'])
        self.assertEqual(starts_for('192.0.2.10', {'ports': [22]}), ['http://192.0.2.10:22/'])
        self.assertEqual(starts_for('http://192.0.2.10:8080/app', {}), ['http://192.0.2.10:8080/app'])
        self.assertEqual(starts_for('2001:db8::1', {'ports': [8080]}), ['http://[2001:db8::1]:8080/'])

    def test_templates_collapse_identifiers_only(self):
        for path, expected in [('/a/5', '/a/{id}'), ('/a/8f14e45fceea167a', '/a/{id}'), ('/news/2024-launch', '/news/2024-launch'),
                               ('/a/:id', '/a/{id}'), ('/a/{x}', '/a/{id}'), ('/', '/'), ('/a/', '/a')]:
            self.assertEqual(template(path), expected)


if __name__ == '__main__':
    unittest.main()
