# Networks, APIs and sign-in

Which resources of the Terraform AWS provider work on the mock for networks, APIs and sign-in, and how sure we are about each.

```mermaid
flowchart LR
    R["recorded on<br/>real AWS"] --> C["<b>Compared</b><br/>the answers are the same"]
    D["AWS's documentation<br/>and API model"] --> T["<b>Tried</b><br/>Terraform creates, changes<br/>and deletes it"]
```

- **Compared with real AWS:** a module with this resource ran on real AWS on 30 December 2026, and the mock gives the same answers.
- **Tried with Terraform only:** real Terraform creates, changes and deletes it on the mock. The details of the answers come from
  AWS's documentation, so a mistake that AWS refuses may pass here.

> [!IMPORTANT]
> How good is "from the documentation"? Ten such modules ran on real AWS afterwards. At the first look, **91.2%** of the values were
> the same (from 73% for transit gateways to 100% for Route 53), and AWS refused things that the mock had accepted. These differences are
> rules now, but expect the same for what is still in the right column.

## Resources

The names are those of the provider, without `aws_`.

<!-- generated: resources -->
| | Compared with real AWS | Tried with Terraform only |
|---|---|---|
| **Network Firewall** | `networkfirewall_firewall`, `networkfirewall_firewall_policy`, `networkfirewall_logging_configuration`, `networkfirewall_rule_group`, `networkfirewall_tls_inspection_configuration` | `networkfirewall_resource_policy`, `networkfirewall_vpc_endpoint_association` |
| **Networks, gateways, endpoints** | `ec2_instance_connect_endpoint`, `ec2_managed_prefix_list`, `ec2_managed_prefix_list_entry`, `ec2_network_insights_path`, `ec2_traffic_mirror_filter`, `ec2_traffic_mirror_filter_rule`, `egress_only_internet_gateway`, `eip`, `eip_association`, `flow_log`, `internet_gateway`, `internet_gateway_attachment`, `main_route_table_association`, `nat_gateway`, `nat_gateway_eip_association`, `network_acl`, `network_acl_association`, `network_acl_rule`, `network_interface`, `network_interface_attachment`, `network_interface_sg_attachment`, `route`, `route_table`, `route_table_association`, `security_group`, `security_group_rule`, `subnet`, `vpc`, `vpc_dhcp_options`, `vpc_dhcp_options_association`, `vpc_endpoint`, `vpc_endpoint_connection_accepter`, `vpc_endpoint_connection_notification`, `vpc_endpoint_policy`, `vpc_endpoint_private_dns`, `vpc_endpoint_route_table_association`, `vpc_endpoint_security_group_association`, `vpc_endpoint_service`, `vpc_endpoint_service_allowed_principal`, `vpc_endpoint_subnet_association`, `vpc_ipam`, `vpc_ipam_pool`, `vpc_ipam_pool_cidr`, `vpc_ipv6_cidr_block_association`, `vpc_peering_connection`, `vpc_peering_connection_accepter`, `vpc_peering_connection_options`, `vpc_security_group_egress_rule`, `vpc_security_group_ingress_rule`, `vpc_security_group_rules_exclusive` | `default_network_acl`, `default_route_table`, `default_security_group`, `default_subnet`, `default_vpc`, `default_vpc_dhcp_options`, `ec2_network_insights_analysis`, `ec2_subnet_cidr_reservation`, `ec2_traffic_mirror_session`, `ec2_traffic_mirror_target`, `eip_domain_name`, `vpc_block_public_access_exclusion`, `vpc_block_public_access_options`, `vpc_ipam_pool_cidr_allocation`, `vpc_ipam_resource_discovery`, `vpc_ipam_scope`, `vpc_ipv4_cidr_block_association`, `vpc_route_server`, `vpc_route_server_endpoint`, `vpc_route_server_peer`, `vpc_route_server_propagation`, `vpc_route_server_vpc_association`, `vpc_security_group_vpc_association` |
| **Direct Connect** | - | `dx_bgp_peer`, `dx_connection`, `dx_connection_association`, `dx_connection_confirmation`, `dx_gateway`, `dx_gateway_association`, `dx_gateway_association_proposal`, `dx_hosted_connection`, `dx_hosted_private_virtual_interface`, `dx_hosted_private_virtual_interface_accepter`, `dx_hosted_public_virtual_interface`, `dx_hosted_public_virtual_interface_accepter`, `dx_hosted_transit_virtual_interface`, `dx_hosted_transit_virtual_interface_accepter`, `dx_lag`, `dx_macsec_key_association`, `dx_private_virtual_interface`, `dx_public_virtual_interface`, `dx_transit_virtual_interface` |
| **Network Manager, Cloud WAN** | - | `networkmanager_attachment_accepter`, `networkmanager_attachment_routing_policy_label`, `networkmanager_connect_attachment`, `networkmanager_connect_peer`, `networkmanager_connection`, `networkmanager_core_network`, `networkmanager_core_network_policy_attachment`, `networkmanager_customer_gateway_association`, `networkmanager_device`, `networkmanager_dx_gateway_attachment`, `networkmanager_global_network`, `networkmanager_link`, `networkmanager_link_association`, `networkmanager_prefix_list_association`, `networkmanager_site`, `networkmanager_site_to_site_vpn_attachment`, `networkmanager_transit_gateway_connect_peer_association`, `networkmanager_transit_gateway_peering`, `networkmanager_transit_gateway_registration`, `networkmanager_transit_gateway_route_table_attachment`, `networkmanager_vpc_attachment` |
| **Transit gateways** | `ec2_transit_gateway`, `ec2_transit_gateway_default_route_table_association`, `ec2_transit_gateway_default_route_table_propagation`, `ec2_transit_gateway_route`, `ec2_transit_gateway_route_table`, `ec2_transit_gateway_route_table_association`, `ec2_transit_gateway_route_table_propagation`, `ec2_transit_gateway_vpc_attachment` | `ec2_transit_gateway_connect`, `ec2_transit_gateway_connect_peer`, `ec2_transit_gateway_multicast_domain`, `ec2_transit_gateway_multicast_domain_association`, `ec2_transit_gateway_multicast_group_member`, `ec2_transit_gateway_multicast_group_source`, `ec2_transit_gateway_peering_attachment`, `ec2_transit_gateway_peering_attachment_accepter`, `ec2_transit_gateway_policy_table`, `ec2_transit_gateway_policy_table_association`, `ec2_transit_gateway_prefix_list_reference` |
| **VPN** | `customer_gateway`, `ec2_client_vpn_authorization_rule`, `ec2_client_vpn_endpoint`, `vpn_connection`, `vpn_connection_route`, `vpn_gateway`, `vpn_gateway_attachment`, `vpn_gateway_route_propagation` | `ec2_client_vpn_network_association`, `ec2_client_vpn_route` |
| **Verified Access** | - | `verifiedaccess_endpoint`, `verifiedaccess_group`, `verifiedaccess_instance`, `verifiedaccess_instance_logging_configuration`, `verifiedaccess_instance_trust_provider_attachment`, `verifiedaccess_trust_provider` |
| **Load balancers** | `lb`, `lb_listener`, `lb_listener_certificate`, `lb_listener_rule`, `lb_target_group`, `lb_target_group_attachment`, `lb_trust_store` | - |
| **Route 53, Resolver, DNS firewall** | `route53_delegation_set`, `route53_health_check`, `route53_record`, `route53_resolver_endpoint`, `route53_resolver_firewall_domain_list`, `route53_resolver_firewall_rule`, `route53_resolver_firewall_rule_group`, `route53_resolver_firewall_rule_group_association`, `route53_resolver_query_log_config`, `route53_resolver_query_log_config_association`, `route53_resolver_rule`, `route53_resolver_rule_association`, `route53_zone` | `route53_cidr_collection`, `route53_cidr_location`, `route53_hosted_zone_dnssec`, `route53_key_signing_key`, `route53_query_log`, `route53_records_exclusive`, `route53_resolver_config`, `route53_resolver_dnssec_config`, `route53_resolver_firewall_config`, `route53_traffic_policy`, `route53_traffic_policy_instance`, `route53_vpc_association_authorization`, `route53_zone_association` |
| **Cloud Map** | `service_discovery_http_namespace`, `service_discovery_instance`, `service_discovery_private_dns_namespace`, `service_discovery_public_dns_namespace`, `service_discovery_service` | - |
| **WAF** | `wafv2_api_key`, `wafv2_ip_set`, `wafv2_regex_pattern_set`, `wafv2_rule_group`, `wafv2_web_acl`, `wafv2_web_acl_association`, `wafv2_web_acl_logging_configuration`, `wafv2_web_acl_rule`, `wafv2_web_acl_rule_group_association` | - |
| **VPC Lattice** | `vpclattice_access_log_subscription`, `vpclattice_auth_policy`, `vpclattice_domain_verification`, `vpclattice_listener`, `vpclattice_listener_rule`, `vpclattice_resource_configuration`, `vpclattice_resource_gateway`, `vpclattice_resource_policy`, `vpclattice_service`, `vpclattice_service_network`, `vpclattice_service_network_resource_association`, `vpclattice_service_network_service_association`, `vpclattice_service_network_vpc_association`, `vpclattice_target_group`, `vpclattice_target_group_attachment` | - |
| **Global Accelerator** | `globalaccelerator_accelerator`, `globalaccelerator_endpoint_group`, `globalaccelerator_listener` | `globalaccelerator_cross_account_attachment`, `globalaccelerator_custom_routing_accelerator`, `globalaccelerator_custom_routing_endpoint_group`, `globalaccelerator_custom_routing_listener` |
| **API Gateway, REST** | `api_gateway_api_key`, `api_gateway_deployment`, `api_gateway_integration`, `api_gateway_integration_response`, `api_gateway_method`, `api_gateway_method_response`, `api_gateway_method_settings`, `api_gateway_model`, `api_gateway_request_validator`, `api_gateway_resource`, `api_gateway_rest_api`, `api_gateway_stage`, `api_gateway_usage_plan`, `api_gateway_usage_plan_key` | `api_gateway_account`, `api_gateway_authorizer`, `api_gateway_base_path_mapping`, `api_gateway_client_certificate`, `api_gateway_documentation_part`, `api_gateway_documentation_version`, `api_gateway_domain_name`, `api_gateway_domain_name_access_association`, `api_gateway_gateway_response`, `api_gateway_rest_api_policy`, `api_gateway_rest_api_put`, `api_gateway_vpc_link` |
| **API Gateway, HTTP and WebSocket** | `apigatewayv2_api`, `apigatewayv2_authorizer`, `apigatewayv2_integration`, `apigatewayv2_route`, `apigatewayv2_stage` | `apigatewayv2_api_mapping`, `apigatewayv2_deployment`, `apigatewayv2_domain_name`, `apigatewayv2_integration_response`, `apigatewayv2_model`, `apigatewayv2_route_response`, `apigatewayv2_routing_rule`, `apigatewayv2_vpc_link` |
| **Cognito** | `cognito_identity_pool`, `cognito_identity_pool_roles_attachment`, `cognito_resource_server`, `cognito_user`, `cognito_user_group`, `cognito_user_in_group`, `cognito_user_pool`, `cognito_user_pool_client`, `cognito_user_pool_domain` | `cognito_identity_pool_provider_principal_tag`, `cognito_identity_provider`, `cognito_log_delivery_configuration`, `cognito_managed_login_branding`, `cognito_managed_user_pool_client`, `cognito_risk_configuration`, `cognito_user_pool_ui_customization` |
| **GuardDuty** | `guardduty_detector`, `guardduty_detector_feature`, `guardduty_filter`, `guardduty_ipset` | `guardduty_invite_accepter`, `guardduty_malware_protection_plan`, `guardduty_member`, `guardduty_member_detector_feature`, `guardduty_organization_admin_account`, `guardduty_organization_configuration`, `guardduty_organization_configuration_feature`, `guardduty_publishing_destination`, `guardduty_threatintelset` |
| **Shield, Firewall Manager** | - | `fms_admin_account`, `fms_policy`, `fms_resource_set`, `shield_application_layer_automatic_response`, `shield_drt_access_log_bucket_association`, `shield_drt_access_role_arn_association`, `shield_proactive_engagement`, `shield_protection`, `shield_protection_group`, `shield_protection_health_check_association`, `shield_subscription` |
| **Route 53 Profiles, Recovery Controller** | - | `route53profiles_association`, `route53profiles_profile`, `route53profiles_resource_association`, `route53recoverycontrolconfig_cluster`, `route53recoverycontrolconfig_control_panel`, `route53recoverycontrolconfig_routing_control`, `route53recoverycontrolconfig_safety_rule`, `route53recoveryreadiness_cell`, `route53recoveryreadiness_readiness_check`, `route53recoveryreadiness_recovery_group`, `route53recoveryreadiness_resource_set` |
| **Network monitors** | - | `internetmonitor_monitor`, `networkflowmonitor_monitor`, `networkflowmonitor_scope`, `networkmonitor_monitor`, `networkmonitor_probe` |
<!-- end -->

The modules behind this table are in [`tests/modules`](../tests/modules). [test_modules.py](../tests/test_modules.py) runs all of them.

## What AWS refuses, and the mock too

| Mistake | Answer |
|---|---|
| DNS over a peering, but the network has no DNS host names | `Public Hostnames are disabled for: vpc-...` |
| A copy of traffic to a network card without a server | `must be attached to a supported instance` |
| A private pool in the free tier of IPAM | `You cannot create a pool in a private scope` |
| Two transit gateways in one region are peered, and the attachment of the asking side is accepted. The other side has an ID of its own | `Cannot accept tgw-attach-... as the source of the peering request` |
| An own default route table for a transit gateway that was made without one | `disable DefaultRouteTableAssociation conflicts with ...` |
| An endpoint in another zone than the gateway load balancer behind it | `does not support the availability zone of the subnet` |
| A fixed answer of VPC Lattice with another status than 404 or 500 | `Provided status code is not supported` |
| An HTTP/2 target group in an HTTP listener of VPC Lattice | `can only be used in an HTTPS listener` |
| A health check for a private or reserved address | `IPv4 address 192.0.2.1 is forbidden` |
| Two multivalue records with the same name and the same address | `a multivalue answer rrset exists with the same name, type, and value` |
| A bucket with the logs of a WAF, a VPC or VPC Lattice is deleted without `force_destroy` | `The bucket you tried to delete is not empty` |

All of them were found by real AWS in the modules of this page. The last one is easy to miss: AWS makes an empty folder in the bucket when
logging is switched on, so the bucket is not empty even if no log ever arrives.

## Good to know

- **No traffic flows.** A firewall, a WAF or a route is created and can be read, but nothing passes through it. The mock does not
  tell you whether a rule blocks the right thing.
- **Things take 2 to 4 seconds here,** where AWS needs minutes: a firewall about 5, a VPN about 6. A module that does not wait for
  something is found here too, but only roughly.
- **The provider has pauses of its own,** whatever AWS answers: 30 seconds for a load balancer, 60 for deleting a queue, 4 minutes
  for a network of a Client VPN.
- **An operation that is missing says so at once:** `NotInMockkitTerraform`. Before, Terraform repeated the request for minutes.

## Not here

Outposts and local gateways, Wavelength, WAF Classic, App Mesh, domain registration, and your own address ranges (BYOIP). Some of them
work in part, as moto does.

Works, but with less behind it:

- **Direct Connect:** a line can be used at once, while AWS needs days.
- **Firewall Manager:** policies are kept, but not carried out in your networks.
- **GuardDuty, Shield and the network monitors** never find anything.
- **An API of API Gateway** cannot be called at its address.
- **CloudFormation:** zones and other things of these services that a stack makes are not shown by their own APIs.
