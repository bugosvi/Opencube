{{- define "opencube.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "opencube.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "opencube.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: opencube
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end -}}

{{- define "opencube.hubSelectorLabels" -}}
app.kubernetes.io/name: {{ include "opencube.name" . }}-hub
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "opencube.agentSelectorLabels" -}}
app.kubernetes.io/name: {{ include "opencube.name" . }}-agent
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "opencube.hubSecretName" -}}
{{- if .Values.hub.existingSecret -}}
{{- .Values.hub.existingSecret -}}
{{- else -}}
{{- printf "%s-hub-secret" (include "opencube.fullname" .) -}}
{{- end -}}
{{- end -}}

{{/*
Enforce PostgreSQL HA requirements:
1. SQLite uses a local single-writer file and MUST NOT run with multiple Hub replicas or HPA enabled.
2. PostgreSQL requires hub.databaseUrl or hub.existingSecret.
3. Multi-replica HA requires a shared signing secret (hub.existingSecret or >=16-char hub.signingSecret)
   so JWT sessions, agent tokens, and OIDC PKCE state work across all replicas.
*/}}
{{- define "opencube.validateStorageHA" -}}
{{- $driver := lower (default "sqlite" .Values.hub.db.driver) -}}
{{- $isPG := or (eq $driver "postgres") (eq $driver "postgresql") -}}
{{- $isHA := or (gt (int .Values.hub.replicas) 1) .Values.hub.autoscaling.enabled -}}
{{- if and (eq $driver "sqlite") $isHA -}}
{{- fail "Invalid OpenCube HA configuration: hub.db.driver=sqlite only supports hub.replicas=1 with hub.autoscaling.enabled=false. Set hub.db.driver=postgres and configure hub.databaseUrl (or hub.existingSecret) for multi-replica deployments." -}}
{{- end -}}
{{- if and $isPG (not .Values.hub.existingSecret) (not .Values.hub.databaseUrl) -}}
{{- fail "Invalid OpenCube PostgreSQL configuration: hub.databaseUrl or hub.existingSecret must be provided when hub.db.driver=postgres." -}}
{{- end -}}
{{- if and $isHA (not .Values.hub.existingSecret) (lt (len (default "" .Values.hub.signingSecret)) 16) -}}
{{- fail "Invalid OpenCube HA configuration: multi-replica deployments require hub.existingSecret or a shared hub.signingSecret of at least 16 characters." -}}
{{- end -}}
{{- end -}}
