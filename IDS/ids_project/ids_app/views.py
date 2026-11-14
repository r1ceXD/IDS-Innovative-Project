import logging
from django.contrib.auth import authenticate, login, logout, get_user_model
from django.contrib.auth.decorators import login_required
from django.conf import settings as django_settings
from django.utils.dateparse import parse_datetime
from django.shortcuts import render, redirect
from django.shortcuts import get_object_or_404
from django.views.decorators.csrf import ensure_csrf_cookie
from django.views.decorators.http import require_http_methods
from django.utils import timezone
from datetime import timedelta
from django.db import models
from django.db import transaction
from .models import IDSStatus, TrafficData, NormalPacket, AnomalyPacket
from .IDS import IntrusionDetectionSystem
import threading
from collections import Counter
import traceback
from django.utils import timezone
from datetime import timedelta
import os
from django.http import JsonResponse, HttpResponse
from django.http import FileResponse, Http404
from django.views.decorators.csrf import csrf_exempt
import csv
from django.db.models import Sum, Count
from django.utils import timezone
from datetime import timedelta
from django.db.models.functions import TruncHour, TruncDate
from django.http import JsonResponse
from django.views.decorators.http import require_http_methods
from .models import EmailSettings
from .models import IDSSettings
import calendar
import datetime
import json
import time, secrets
from django.core.mail import send_mail
from django.conf import settings as django_settings
from django.utils.crypto import salted_hmac, constant_time_compare
import math
from django.core.cache import cache
from django.utils import timezone

logger = logging.getLogger(__name__)

# Absolute paths for important files
PROJECT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
MODELS_DIR = os.path.join(PROJECT_DIR, "models")  # Models directory
TRAFFIC_DATA_CSV = os.path.join(PROJECT_DIR, "traffic_data.csv")  # Traffic data CSV
SCALER_FILE = os.path.join(PROJECT_DIR, "scaler.joblib")  # Scaler file
IDS_LOG = os.path.join(PROJECT_DIR, "ids_log.txt")  # Log file

ids_instance = None
ids_thread = None

# Each one renders its HTML template
# The data on each of the page is loaded seperately by the page's Javascript
@ensure_csrf_cookie
def dashboard(request):
    return render(request, 'ids_app/dashboard.html')

@ensure_csrf_cookie
def logs(request):
    return render(request, 'ids_app/logs.html')

@ensure_csrf_cookie
def traffic(request):
    return render(request, 'ids_app/traffic.html')

@ensure_csrf_cookie
def settings(request):
    return render(request, 'ids_app/settings.html')

OTP_TTL = 300 # How long the code lasts
OTP_MAX_TRIES = 5 # Max number of tries
RESEND_COOLDOWN = 10 # How long the cooldown is

# Hashes the code
def otp_hash(code):
    return salted_hmac('ids-otp', code).hexdigest()

# Sends the code to the email address
def send_otp_email(to_addr, code):
    send_mail(
        subject='Verification code for IDS Login',
        message=f'Your verification code is {code}. The code will expire in 5 minutes.',
        from_email=django_settings.DEFAULT_FROM_EMAIL,
        recipient_list=[to_addr],
        fail_silently=False,
    )

# Authenticates and redirects to the other factor authentication page
def login_view(request):
    error = request.session.pop('login_notice', None)
    if request.method == 'POST':
        user = authenticate(request,username=request.POST.get('id'), password=request.POST.get('password'))
        if user is None:
            error = 'Invalid ID or password'
        elif not user.email:
            error = 'This account has no email address.'
        else:
            error = issue_otp(request, user)
            if error is None:
                return redirect('verify')
    return render(request, 'ids_app/login.html', {'error': error})

# Creates the 6 digit code, emails it and stores it in the session
def issue_otp(request, user):
    code = f'{secrets.randbelow(10**6):06d}'
    try:
        send_otp_email(user.email, code)
    except Exception:
        logger.exception('Could not send verification code through email')
        return 'Could not send the verification email. You can try again later.'
    local, domain = user.email.split('@', 1)
    request.session['otp'] = {
        'uid': user.pk,
        'hash': otp_hash(code),
        'exp': time.time() + OTP_TTL,  
        'tries': 0,
        'sent': time.time(),
        'masked': f'{local[:2]}***@{domain}',
    }
    return None

# Verification part through the code
def verify_view(request):
    data = request.session.get('otp')
    if not data:
        return redirect('login')
    notice = request.session.pop('verify_notice', None)
    error = None
    # If the code has expired, it will ask for a resend
    expired = time.time() > data['exp']
    if expired:
        error = 'Code has expired, please request a resend'
    elif request.method == 'POST':
        # If the number of tries exceeds the five, then it will redirect to login page
        if data['tries'] >= OTP_MAX_TRIES:
            request.session.pop('otp', None)
            request.session['login_notice'] = 'You entered too many wrong codes. Please log in again.'
            return redirect('login')
        code = request.POST.get('code', '').strip()
        # Compares the code entered with the given code (hashed) and log the user in if it matches
        if constant_time_compare(otp_hash(code), data['hash']):
            user = get_user_model().objects.get(pk=data['uid'])
            request.session.pop('otp', None)
            login(request, user, backend='django.contrib.auth.backends.ModelBackend')
            return redirect('dashboard')
        # Each wrong code entered will add to the counter
        data['tries'] += 1
        request.session['otp'] = data
        error = 'Incorrect code'
    return render(request, 'ids_app/verify.html', {'error': error, 'notice': notice, 'masked': data.get('masked')})

# Handles the resending of the code
@require_http_methods(["POST"])
def resend_view(request):
    data = request.session.get('otp')
    if not data:
        return redirect('login')
    wait = RESEND_COOLDOWN - (time.time() - data.get('sent', 0))
    if wait > 0:
        request.session['verify_notice'] = f'Please wait {int(wait) + 1} seconds before requesting a new code.'
        return redirect('verify')
    user = get_user_model().objects.get(pk=data['uid'])
    err = issue_otp(request, user)
    request.session['verify_notice'] = err or 'A new code has been sent.'
    return redirect('verify')

# Redirect to login page
def logout_view(request):
    logout(request)
    return redirect('login')

def get_logs(request):
    if not os.path.exists(IDS_LOG):
        open(IDS_LOG, 'a').close()
    try:
        with open(IDS_LOG, 'r') as log_file:
            logs = log_file.read()
        return HttpResponse(logs, content_type='text/plain')
    except Exception as e:
        logger.error("Error reading logs: %s", traceback.format_exc())
        return JsonResponse({'error': 'An internal error has occurred.'}, status=500)

def get_traffic_data_csv(request):
    if not os.path.exists(TRAFFIC_DATA_CSV):
        open(TRAFFIC_DATA_CSV, 'a').close()
    try:
        with open(TRAFFIC_DATA_CSV, 'r') as csv_file:
            csv_content = csv_file.read()
        return HttpResponse(csv_content, content_type='text/csv')
    except Exception as e:
        logger.error("Error reading traffic data CSV: %s", traceback.format_exc())
        return JsonResponse({'error': 'An internal error has occurred.'}, status=500)


@csrf_exempt
@require_http_methods(["POST"])
def clean_database(request):
    try:
        TrafficData.objects.all().delete()
        IDSStatus.objects.all().delete()
        return JsonResponse({'success': True, 'message': 'Database cleaned successfully'})
    except Exception as e:
        logger.error(f"Error cleaning database: {str(e)}")
        return JsonResponse({'success': False, 'error': 'Failed to clean database'}, status=500)


@csrf_exempt
@require_http_methods(["POST"])
def clean_log_file(request):
    try:
        open('ids_log.txt', 'w').close()
        return JsonResponse({'success': True, 'message': 'Log file cleaned successfully'})
    except Exception as e:
        logger.error(f"Error cleaning log file: {str(e)}")
        return JsonResponse({'success': False, 'error': 'Failed to clean log file'}, status=500)


@csrf_exempt
@require_http_methods(["POST"])
def clean_traffic_data(request):
    try:
        open('traffic_data.csv', 'w').close()
        return JsonResponse({'success': True, 'message': 'Traffic data file cleaned successfully'})
    except Exception as e:
        logger.error(f"Error cleaning traffic data file: {str(e)}")
        return JsonResponse({'success': False, 'error': 'Failed to clean traffic data file'}, status=500)


@csrf_exempt
@require_http_methods(["POST"])
def clean_scaler(request):
    try:
        if os.path.exists(SCALER_FILE):
            os.remove(SCALER_FILE)
            return JsonResponse({'success': True, 'message': 'Scaler file removed successfully'})
        else:
            return JsonResponse({'success': True, 'message': 'Scaler file does not exist'})
    except Exception as e:
        logger.error(f"Error removing scaler file: {str(e)}")
        return JsonResponse({'success': False, 'error': 'Failed to remove scaler file'}, status=500)

def get_ids_status(request):
    global ids_instance, ids_thread

    status, created = IDSStatus.objects.get_or_create(
        pk=1, defaults={'is_active': False}
    )

    is_running = (
        ids_instance is not None
        and ids_thread is not None
        and ids_thread.is_alive()
        and ids_instance.is_running()
    )

    if status.is_active != is_running:
        status.is_active = is_running
        status.save(update_fields=['is_active'])

    return JsonResponse({'is_active': is_running})

def get_available_interfaces(request):
    interfaces = IntrusionDetectionSystem.get_available_interfaces()
    return JsonResponse({'interfaces': interfaces})


@require_http_methods(["POST"])
def set_interface(request):
    interface = request.POST.get('interface')
    if not interface:
        return JsonResponse({'error': 'No interface provided'}, status=400)

    global ids_instance
    if ids_instance:
        ids_instance.set_interface(interface)
        return JsonResponse({'success': True, 'message': f'Interface set to {interface}'})
    else:
        return JsonResponse({'error': 'IDS is not initialized'}, status=400)


def get_current_interface(request):
    global ids_instance
    if ids_instance:
        return JsonResponse({'interface': ids_instance.interface})
    else:
        return JsonResponse({'error': 'IDS is not initialized'}, status=400)

def get_traffic_data(request):
    global ids_instance
    if ids_instance and ids_instance.is_running():
        with ids_instance.buffer_lock:  # Use the same lock as in IDS class
            total_packets = ids_instance.packet_count
            normal_packets = ids_instance.normal_count
            anomaly_packets = ids_instance.anomaly_count

        # Ensure total_packets is at least the sum of normal and anomaly packets
        total_packets = max(total_packets, normal_packets + anomaly_packets)

        # Get the latest connection
        latest_conn_key = next(
            reversed(ids_instance.feature_extractor.connections.keys()), None)
        latest_conn = ids_instance.feature_extractor.connections.get(
            latest_conn_key)

        if latest_conn and latest_conn_key:
            protocol_type = ids_instance.feature_extractor.PROTOCOL_TYPES.get(
                latest_conn_key[4], 'ARP')
            flag = latest_conn.flags[-1] if latest_conn.flags else ''
        else:
            protocol_type = ''
            flag = ''
    else:
        # If IDS is not running, return the last known values from the database
        last_data = TrafficData.objects.last()
        if last_data:
            total_packets = last_data.total_packets
            normal_packets = last_data.normal_packets
            anomaly_packets = last_data.anomaly_packets
            protocol_type = last_data.protocol_type
            flag = last_data.flag
        else:
            return JsonResponse({'error': 'No data available'})

    # Ensure total_packets is at least the sum of normal and anomaly packets
    total_packets = max(total_packets, normal_packets + anomaly_packets)

    return JsonResponse({
        'total_packets': total_packets,
        'normal_packets': normal_packets,
        'anomaly_packets': anomaly_packets,
        'protocol_type': protocol_type,
        'flag': flag,
    })


def get_historical_data(request):
    end_time = timezone.now().replace(minute=0, second=0, microsecond=0)
    start_time = end_time - timedelta(hours=24)

    # Group data by hour and get the sum of packets
    data = TrafficData.objects.filter(timestamp__range=(start_time, end_time)) \
        .annotate(hour=TruncHour('timestamp')) \
        .values('hour') \
        .annotate(
            total_packets=Sum('total_packets'),
            normal_packets=Sum('normal_packets'),
            anomaly_packets=Sum('anomaly_packets')
        ) \
        .order_by('hour')

    # Create a dictionary with all hours initialized to 0
    all_hours = {start_time + timedelta(hours=i): {
        'total_packets': 0,
        'normal_packets': 0,
        'anomaly_packets': 0
    } for i in range(25)}  # 25 to include the current hour

    # Update the dictionary with actual data
    for entry in data:
        all_hours[entry['hour']] = {
            'total_packets': entry['total_packets'],
            'normal_packets': entry['normal_packets'],
            'anomaly_packets': entry['anomaly_packets']
        }

    # Ensure data consistency
    for hour_data in all_hours.values():
        hour_data['total_packets'] = max(hour_data['total_packets'], 
                                         hour_data['normal_packets'] + hour_data['anomaly_packets'])

    # Format data for the response
    formatted_data = {
        'timestamps': [hour.isoformat() for hour in all_hours.keys()],
        'total_packets': [data['total_packets'] for data in all_hours.values()],
        'normal_packets': [data['normal_packets'] for data in all_hours.values()],
        'anomaly_packets': [data['anomaly_packets'] for data in all_hours.values()],
    }

    # Get protocol and flag distribution (last 24 hours)
    protocol_data = TrafficData.objects.filter(timestamp__range=(start_time, end_time)) \
        .values('protocol_type') \
        .annotate(count=Sum('total_packets')) \
        .order_by('-count')[:5]

    flag_data = TrafficData.objects.filter(timestamp__range=(start_time, end_time)) \
        .values('flag') \
        .annotate(count=Sum('total_packets')) \
        .order_by('-count')[:5]

    formatted_data['protocol_types'] = {entry['protocol_type']: entry['count'] for entry in protocol_data}
    formatted_data['flags'] = {entry['flag']: entry['count'] for entry in flag_data}

    return JsonResponse(formatted_data)


def get_csv_data(request):
    protocol_counter = Counter()
    flag_counter = Counter()
    total_packets = 0
    normal_packets = 0
    anomaly_packets = 0

    try:
        # Ensure the file exists
        if not os.path.exists('traffic_data.csv'):
            open('traffic_data.csv', 'w').close() 
            
        with open('traffic_data.csv', 'r') as csvfile:
            reader = csv.DictReader(csvfile)
            for row in reader:
                total_packets += 1
                if row['class'] == 'normal':
                    normal_packets += 1
                else:
                    anomaly_packets += 1
                protocol_counter[row['protocol_type']] += 1
                flag_counter[row['flag']] += 1

        return JsonResponse({
            'total_packets': total_packets,
            'normal_packets': normal_packets,
            'anomaly_packets': anomaly_packets,
            'protocol_types': dict(protocol_counter.most_common(5)),
            'flags': dict(flag_counter.most_common(5))
        })
    except Exception as e:
        logger.error("An error occurred while processing the CSV data: %s", str(e))
        return JsonResponse({'error': 'An internal error has occurred!'}, status=500)

def _get_dashboard_datetime_range(request):
    start_value = request.GET.get("start_datetime", "").strip()
    end_value = request.GET.get("end_datetime", "").strip()

    if bool(start_value) != bool(end_value):
        return None, None, JsonResponse(
            {"error": "Both start and end date/time are required."},
            status=400
        )

    if not start_value and not end_value:
        return None, None, None

    start_datetime = parse_datetime(start_value)
    end_datetime = parse_datetime(end_value)

    if start_datetime is None or end_datetime is None:
        return None, None, JsonResponse(
            {"error": "Invalid date/time format."},
            status=400
        )

    if django_settings.USE_TZ:
        if timezone.is_naive(start_datetime):
            start_datetime = timezone.make_aware(
                start_datetime, timezone.get_current_timezone()
            )
        if timezone.is_naive(end_datetime):
            end_datetime = timezone.make_aware(
                end_datetime, timezone.get_current_timezone()
            )
    else:
        if timezone.is_aware(start_datetime):
            start_datetime = timezone.make_naive(
                start_datetime, timezone.get_current_timezone()
            )
        if timezone.is_aware(end_datetime):
            end_datetime = timezone.make_naive(
                end_datetime, timezone.get_current_timezone()
            )

    if end_datetime < start_datetime:
        return None, None, JsonResponse(
            {"error": "End date/time must not be earlier than start date/time."},
            status=400
        )

    return start_datetime, end_datetime, None


@require_http_methods(["GET"])
def get_dashboard_filtered_data(request):
    start_datetime, end_datetime, error = _get_dashboard_datetime_range(request)

    if error:
        return error

    if start_datetime is None or end_datetime is None:
        return JsonResponse(
            {"error": "Please select both a start and end date/time."},
            status=400
        )

    normal_qs = NormalPacket.objects.filter(
        timestamp__range=(start_datetime, end_datetime)
    )

    anomaly_qs = AnomalyPacket.objects.filter(
        timestamp__range=(start_datetime, end_datetime)
    )

    normal_count = normal_qs.count()
    anomaly_count = anomaly_qs.count()

    # Combine protocol and flag counts from normal and anomaly packets.
    def get_distribution(field_name):
        combined = {}

        for queryset in (normal_qs, anomaly_qs):
            results = (
                queryset.values(field_name)
                .annotate(packet_count=Count("id"))
            )

            for result in results:
                label = result[field_name] or "Unknown"
                combined[label] = (
                    combined.get(label, 0) + result["packet_count"]
                )

        return dict(
            sorted(
                combined.items(),
                key=lambda item: item[1],
                reverse=True
            )[:5]
        )

    protocol_types = get_distribution("protocol")
    flags = get_distribution("flag")

    # Group packet records by hour for the traffic chart.
    hourly_data = {}

    for packet_type, queryset in (
        ("normal", normal_qs),
        ("anomaly", anomaly_qs)
    ):
        results = (
            queryset.annotate(hour=TruncHour("timestamp"))
            .values("hour")
            .annotate(packet_count=Count("id"))
        )

        for result in results:
            hour = result["hour"]

            if hour not in hourly_data:
                hourly_data[hour] = {
                    "normal": 0,
                    "anomaly": 0
                }

            hourly_data[hour][packet_type] += result["packet_count"]

    timeline = [
        {
            "timestamp": hour.isoformat(),
            "normal": values["normal"],
            "anomaly": values["anomaly"]
        }
        for hour, values in sorted(hourly_data.items())
    ]

    daily_data = {}

    for packet_type, queryset in (
        ("normal", normal_qs),
        ("anomaly", anomaly_qs)
    ):
        results = (
            queryset.annotate(day=TruncDate("timestamp"))
            .values("day")
            .annotate(packet_count=Count("id"))
        )

        for result in results:
            day = result["day"]
            date_key = day.isoformat()

            if date_key not in daily_data:
                daily_data[date_key] = {
                    "total": 0,
                    "normal": 0,
                    "anomaly": 0
                }

            daily_data[date_key][packet_type] += result["packet_count"]
            daily_data[date_key]["total"] += result["packet_count"]

    daily = [
        {
            "date": date,
            **values
        }
        for date, values in sorted(daily_data.items())
    ]

    return JsonResponse({
        "total_packets": normal_count + anomaly_count,
        "normal_packets": normal_count,
        "anomaly_packets": anomaly_count,
        "protocol_types": protocol_types,
        "flags": flags,
        "timeline": timeline,
        "daily": daily
    })

@require_http_methods(["GET"])
def get_email_settings(request):
    settings, created = EmailSettings.objects.get_or_create(pk=1)
    return JsonResponse({
        'email_sender': settings.email_sender,
        'email_recipient': settings.email_recipient,
        'smtp_server': settings.smtp_server,
        'smtp_port': settings.smtp_port,
    })

@require_http_methods(["POST"])
def update_email_settings(request):
    email_sender = request.POST.get('email_sender')
    email_password = request.POST.get('email_password')
    email_recipient = request.POST.get('email_recipient')
    smtp_server = request.POST.get('smtp_server')
    smtp_port = request.POST.get('smtp_port')

    settings, created = EmailSettings.objects.get_or_create(pk=1)
    settings.email_sender = email_sender
    if email_password:  # Only update password if provided
        settings.email_password = email_password
    settings.email_recipient = email_recipient
    settings.smtp_server = smtp_server
    settings.smtp_port = int(smtp_port)
    settings.save()

    return JsonResponse({'success': True, 'message': 'Email settings updated successfully'})


@require_http_methods(["GET"])
def get_ids_settings(request):
    settings = IDSSettings.get_settings()
    return JsonResponse({
        'detect_internal': settings.detect_internal,
    })


@require_http_methods(["POST"])
def update_ids_settings(request):
    detect_internal = request.POST.get('detect_internal') == 'true'
    settings = IDSSettings.get_settings()
    settings.detect_internal = detect_internal
    settings.save()

    global ids_instance
    if ids_instance:
        ids_instance.feature_extractor.detect_internal = detect_internal

    return JsonResponse({'success': True, 'message': 'IDS settings updated successfully'})


@require_http_methods(["POST"])
def toggle_ids(request):
    global ids_instance, ids_thread
    status, created = IDSStatus.objects.get_or_create(
        pk=1, defaults={'is_active': False})

    # Decide from the REAL running state (same check get_ids_status uses),
    # not the database flag, so the toggle and the status poll can never disagree.
    is_running = (
        ids_instance is not None
        and ids_thread is not None
        and ids_thread.is_alive()
        and ids_instance.is_running()
    )

    try:
        if not is_running:
            logger.info("Activating IDS")
            if not ids_instance:
                settings = IDSSettings.get_settings()
                ids_instance = IntrusionDetectionSystem(
                    os.path.join(MODELS_DIR, "NSL-KDD-RF-model.joblib"),
                    os.path.join(MODELS_DIR, "feature_names.pkl"),
                    interface="Wi-Fi",
                    detect_internal=settings.detect_internal
                )

            # Make sure a previous capture thread has fully finished
            if ids_thread is not None and ids_thread.is_alive():
                ids_thread.join(timeout=5)
            if ids_thread is not None and ids_thread.is_alive():
                return JsonResponse(
                    {'error': 'The previous capture is still shutting down. Please try again.'},
                    status=409)

            ids_thread = threading.Thread(
                target=ids_instance.start_detection, daemon=True)
            ids_thread.start()
            status.is_active = True
        else:
            logger.info("Deactivating IDS")
            ids_instance.stop_detection()
            status.is_active = False

        status.save()
        logger.info(f"IDS status toggled to: {status.is_active}")
        return JsonResponse({'is_active': status.is_active})
    except Exception as e:
        error_message = f"Error toggling IDS: {str(e)}"
        logger.error(f"{error_message}\n{traceback.format_exc()}")
        return JsonResponse({'error': "An internal error has occurred. Please try again later."}, status=500)

# Detailed Investigation Function
def investigation_detail(request, packet_type, packet_id):
    from django.shortcuts import get_object_or_404
    from .models import NormalPacket, AnomalyPacket

    if packet_type == "normal":
        packet = get_object_or_404(NormalPacket, pk=packet_id)
        classification = "Normal"

    elif packet_type == "anomaly":
        packet = get_object_or_404(AnomalyPacket, pk=packet_id)
        classification = "Anomaly"

    else:
        raise Http404("Invalid packet type")

    return render(request, "ids_app/investigation_detail.html", {
        "packet": packet,
        "classification": classification,
    })

# Export functionality


def export_traffic_csv(request):
    csv_path = os.path.join(django_settings.BASE_DIR, "..", "traffic_data.csv")
    if not os.path.exists(csv_path):
        raise Http404("Traffic data file not found.")
    return FileResponse(open(csv_path, "rb"), as_attachment=True, filename="traffic_data.csv")

# Incident/acknowledgement workflow


def get_incidents(request):
    packet_type = request.GET.get("type", "all").lower()
    status = request.GET.get("status", "ALL").upper()

    if packet_type not in ("all", "normal", "anomaly"):
        return JsonResponse({"error": "Invalid type"}, status=400)

    if status != "ALL" and status not in AnomalyPacket.Status.values:
        return JsonResponse({"error": "Invalid status"}, status=400)

    # Read the selected date/time range
    start_value = request.GET.get("start_datetime", "").strip()
    end_value = request.GET.get("end_datetime", "").strip()

    if bool(start_value) != bool(end_value):
        return JsonResponse(
            {"error": "Both start and end date/time are required."},
            status=400
        )

    start_datetime = None
    end_datetime = None

    # Convert the submitted values into datetime objects
    if start_value and end_value:
        start_datetime = parse_datetime(start_value)
        end_datetime = parse_datetime(end_value)

        if start_datetime is None or end_datetime is None:
            return JsonResponse(
                {"error": "Invalid date/time format."},
                status=400
            )

        # Handle Django timezone settings
        if django_settings.USE_TZ:
            if timezone.is_naive(start_datetime):
                start_datetime = timezone.make_aware(
                    start_datetime, timezone.get_current_timezone()
                )

            if timezone.is_naive(end_datetime):
                end_datetime = timezone.make_aware(
                    end_datetime, timezone.get_current_timezone()
                )
        else:
            if timezone.is_aware(start_datetime):
                start_datetime = timezone.make_naive(
                    start_datetime, timezone.get_current_timezone()
                )

            if timezone.is_aware(end_datetime):
                end_datetime = timezone.make_naive(
                    end_datetime, timezone.get_current_timezone()
                )

        if end_datetime < start_datetime:
            return JsonResponse(
                {"error": "End date/time must not be earlier than start date/time."},
                status=400
            )

    rows = []

    # Retrieve normal packets
    if packet_type in ("all", "normal"):
        normal_queryset = NormalPacket.objects.all()

        if start_datetime is not None:
            normal_queryset = normal_queryset.filter(
                timestamp__gte=start_datetime,
                timestamp__lte=end_datetime
            )

        for p in normal_queryset.order_by("-timestamp")[:100]:
            rows.append((p.timestamp, {
                "id": p.id,
                "packet_type": "normal",
                "source_ip": p.source_ip,
                "destination_ip": p.destination_ip,
                "protocol": p.protocol,
                "service": p.service,
                "severity": None,
                "confidence": None,
                "timestamp": p.timestamp.isoformat(),
                "status": "NEW",
                "acknowledged_at": None,
                "resolved_at": None,
            }))

    # Retrieve anomaly packets
    if packet_type in ("all", "anomaly"):
        anomaly_queryset = AnomalyPacket.objects.all()

        if start_datetime is not None:
            anomaly_queryset = anomaly_queryset.filter(
                timestamp__gte=start_datetime,
                timestamp__lte=end_datetime
            )

        # Apply the status filter to the Anomaly tab
        if packet_type == "anomaly" and status != "ALL":
            anomaly_queryset = anomaly_queryset.filter(status=status)

        for p in anomaly_queryset.order_by("-timestamp")[:100]:
            rows.append((p.timestamp, {
                "id": p.id,
                "packet_type": "anomaly",
                "source_ip": p.source_ip,
                "destination_ip": p.destination_ip,
                "protocol": p.protocol,
                "service": p.service,
                "severity": p.severity,
                "confidence": p.confidence,
                "timestamp": p.timestamp.isoformat(),
                "status": p.status,
                "acknowledged_at": p.acknowledged_at.isoformat() if p.acknowledged_at else None,
                "resolved_at": p.resolved_at.isoformat() if p.resolved_at else None,
            }))

    # Sort newest packets first
    rows.sort(key=lambda r: r[0], reverse=True)

    return JsonResponse({
        "packets": [r[1] for r in rows[:100]]
    })

@require_http_methods(["POST"])
def advance_incident(request, packet_id):
    packet = get_object_or_404(AnomalyPacket, pk=packet_id)
    Status = AnomalyPacket.Status

    # Cycle: New -> Acknowledged -> Resolved -> New
    if packet.status == Status.NEW:
        packet.status = Status.ACKNOWLEDGED
        packet.acknowledged_at = timezone.now()
        packet.resolved_at = None
    elif packet.status == Status.ACKNOWLEDGED:
        packet.status = Status.RESOLVED
        packet.resolved_at = timezone.now()
    else:  # RESOLVED -> back to NEW
        packet.status = Status.NEW
        packet.acknowledged_at = None
        packet.resolved_at = None

    packet.save()
    return JsonResponse({"success": True, "status": packet.status})

def get_calendar_data(request):
    now_local = timezone.localtime(timezone.now()) if timezone.is_aware(timezone.now()) else datetime.datetime.now()
    try:
        year = int(request.GET.get('year', now_local.year))
        month = int(request.GET.get('month', now_local.month))
    except (ValueError, TypeError):
        year = now_local.year
        month = now_local.month

    if month < 1: month = 1
    if month > 12: month = 12

    first_weekday, num_days = calendar.monthrange(year, month)

    days_data = []
    for day in range(1, num_days + 1):
        date_str = f"{year}-{month:02d}-{day:02d}"
        days_data.append({
            'day': day,
            'date': date_str,
            'total': 0,
            'normal': 0,
            'anomaly': 0
        })

    return JsonResponse({
        'year': year,
        'month': month,
        'first_weekday': first_weekday,
        'days': days_data
    })

@require_http_methods(["POST"])
def flag_normal_packet(request, packet_id):
    severity = request.POST.get("severity", "").upper()
    if severity not in ("LOW", "MEDIUM", "HIGH"):
        return JsonResponse({"error": "Invalid severity"}, status=400)

    with transaction.atomic():
        normal = get_object_or_404(NormalPacket, pk=packet_id)

        anomaly = AnomalyPacket.objects.create(
            source_ip=normal.source_ip,
            destination_ip=normal.destination_ip,
            protocol=normal.protocol,
            service=normal.service,
            duration=normal.duration,
            src_bytes=normal.src_bytes,
            dst_bytes=normal.dst_bytes,
            severity=severity,
            confidence=0,
            manual_anomaly_reclassification=True,
            status=AnomalyPacket.Status.NEW,
        )
        # timestamp uses auto_now_add, which overwrites any value passed to
        # create(). update() bypasses that, so the original capture time is kept.
        AnomalyPacket.objects.filter(pk=anomaly.pk).update(timestamp=normal.timestamp)

        normal.delete()

    return JsonResponse({"success": True, "anomaly_id": anomaly.id})
