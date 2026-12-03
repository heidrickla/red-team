import type { ComponentType } from "react";
import type { FieldKind, WidgetProps } from "./types";
import {
  AccountField,
  AdDomainField,
  AssetField,
  AwsAccountField,
  AwsProfileField,
  ChoiceField,
  CidrField,
  DomainField,
  ImageField,
  IntField,
  IpField,
  K8sNodeField,
  LocalFileField,
  NodePathField,
  OriginField,
  PortField,
  PortsField,
  RegionsField,
  RunRefField,
  ServerNameField,
} from "./widgets";

// Typed as a full Record, so a FieldKind added to types.ts without a widget fails the build.
export const WIDGETS: Record<FieldKind, ComponentType<WidgetProps>> = {
  ip: IpField,
  cidr: CidrField,
  origin: OriginField,
  ports: PortsField,
  port: PortField,
  int: IntField,
  choice: ChoiceField,
  domain: DomainField,
  "server-name": ServerNameField,
  "ad-domain": AdDomainField,
  "k8s-node": K8sNodeField,
  "local-file": LocalFileField,
  "node-path": NodePathField,
  image: ImageField,
  "run-ref": RunRefField,
  "aws-profile": AwsProfileField,
  account: AccountField,
  "aws-account": AwsAccountField,
  regions: RegionsField,
  asset: AssetField,
};

// Kinds whose widget spans both form columns, as the origin does in the mockup.
export const WIDE_KINDS: ReadonlySet<FieldKind> = new Set<FieldKind>(["origin"]);
